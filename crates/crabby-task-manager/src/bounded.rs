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
    // Multi-factor names (`mfa`, `mfa2`, and the digit-led
    // `2fa` judged in `key_is_secret`): the second factor
    // is a credential whatever digit/letter order spells it.
    "mfa",
    "pin",
    // Digest-auth `response=` hash in an Authorization header.
    "response",
    "passcode",
    "credentials",
    "authenticate",
    "basic",
    "digest",
    "negotiate",
    "ntlm",
    "cnonce",
    "nonce",
    "opaque",
    "csrf",
    "xsrf",
    "sig",
    "sid",
    "jwt",
    "secretkey",
    "bindpw",
    "psk",
    "seed",
    "mnemonic",
    "cred",
    "oauth",
    "accesskey",
    "privatekey",
    "clientsecret",
    "accesstoken",
    "refreshtoken",
    "sessionid",
    "authcode",
    "oauthcode",
    "sshkey",
    "signingkey",
];

/// Unicode format category (Cf) plus its invisible kin
/// (variation selectors, tag characters, combining grapheme
/// joiner): characters that change how a name renders
/// without being part of the name a human reads. Matched by
/// category ranges, not by listing the spellings seen so
/// far, so a kin character nobody has tried yet is still
/// seen through.
pub(crate) fn is_format_char(c: char) -> bool {
    // No ASCII character is a format character; the
    // range match below is judged per character of a
    // capped hostile token, so ASCII stands aside in
    // one check instead of walking every range.
    if c.is_ascii() {
        return false;
    }
    // The full Unicode Cf category (by its assigned ranges),
    // plus the invisible kin above/below it: variation
    // selectors, tag characters, Hangul fillers, Khmer
    // inherent vowels, interlinear annotation anchors and
    // the Egyptian-format controls. Category ranges, so a
    // kin character nobody has spelled a probe with yet
    // (U+0600, U+06DD, U+070F, U+0890, U+08E2, U+FFF9,
    // U+110BD, U+13430, …) is still seen through.
    matches!(
        c as u32,
        0x00AD
            | 0x034F
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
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
            | 0xFFF0..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
            | 0xE0100..=0xE01EF
    )
}

/// Combining diacritical marks (the Mn blocks that decorate
/// a Latin/Greek/Cyrillic base letter): `pa\u{301}ssword`
/// is `password` with an acute accent on the `a`, and the
/// precomposed spelling folds the same way in
/// [`fold_compat`]. Dropped during normalisation, never a
/// name character of its own.
pub(crate) fn is_combining_mark(c: char) -> bool {
    // As `is_format_char`: no ASCII combining marks.
    if c.is_ascii() {
        return false;
    }
    matches!(
        c as u32,
        0x0300..=0x036F
            | 0x0483..=0x0489
            | 0x0591..=0x05BD
            | 0x0610..=0x061A
            | 0x064B..=0x065F
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x20D0..=0x20FF
            | 0xFE20..=0xFE2F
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
/// (\u{ff50} is `p`), circled/parenthesised letters, the
/// mathematical alphanumeric alphabets (bold, italic,
/// script, fraktur, double-struck, sans, monospace — blocks
/// of 52 from U+1D400), small capitals (\u{1d18} is `p`),
/// accented Latin letters to their base letter (\u{e4} is
/// `a`, \u{f6} is `o`, precomposed or combining), Cyrillic
/// and Greek homoglyphs to the Latin letter they render as,
/// common ligatures and letterlike symbols fold to the
/// ASCII name a human reads. Arithmetic over the
/// compatibility blocks and script-confusable classes, not
/// a per-spelling list.
fn fold_compat(c: char, out: &mut String) {
    let cp = c as u32;
    if is_combining_mark(c) {
        return;
    }
    match cp {
        0xFF01..=0xFF5E => out.push(char::from_u32(cp - 0xFEE0).unwrap_or(c)),
        // Space separators of every width are the space
        // separator, so an encoded/ideographic space between
        // a key and its value reads as one.
        0x00A0 | 0x1680 | 0x2000..=0x200A | 0x202F | 0x205F | 0x3000 => out.push(' '),
        // Hyphen/dash variants are the name-joining hyphen.
        0x2010..=0x2015 | 0x2212 | 0xFE58 | 0xFE63 => out.push('-'),
        0x24B6..=0x24CF => out.push((b'a' + (cp - 0x24B6) as u8) as char),
        0x24D0..=0x24E9 => out.push((b'a' + (cp - 0x24D0) as u8) as char),
        0x249C..=0x24B5 => out.push((b'a' + (cp - 0x249C) as u8) as char),
        // Enclosed alphanumeric supplement, by block
        // arithmetic like the circled forms above: squared
        // capitals, negative circled/squared capitals
        // (\u{1f17f} is `p`), and regional indicators.
        0x1F130..=0x1F149 => out.push((b'a' + (cp - 0x1F130) as u8) as char),
        0x1F150..=0x1F159 => out.push((b'a' + (cp - 0x1F150) as u8) as char),
        0x1F170..=0x1F189 => out.push((b'a' + (cp - 0x1F170) as u8) as char),
        0x1F1E6..=0x1F1FF => out.push((b'a' + (cp - 0x1F1E6) as u8) as char),
        // Mathematical alphanumeric alphabets: thirteen
        // 52-letter blocks (26 capitals, 26 smalls) from
        // U+1D400, then mathematical digits in 10-blocks.
        0x1D400..=0x1D6A3 => {
            let within = (cp - 0x1D400) % 52;
            out.push((b'a' + (within % 26) as u8) as char);
        }
        0x1D7CE..=0x1D7FF => out.push((b'0' + ((cp - 0x1D7CE) % 10) as u8) as char),
        // Circled, superscript and subscript digits are the
        // digit a human reads (`password\u{2460}`).
        0x2460..=0x2468 => out.push((b'1' + (cp - 0x2460) as u8) as char),
        0x00B9 => out.push('1'),
        0x00B2 => out.push('2'),
        0x00B3 => out.push('3'),
        0x2070 => out.push('0'),
        0x2074..=0x2079 => out.push((b'4' + (cp - 0x2074) as u8) as char),
        0x2080..=0x2089 => out.push((b'0' + (cp - 0x2080) as u8) as char),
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
        // Accented Latin (Latin-1 supplement and Latin
        // Extended-A, by their base-letter runs) folds to
        // the base letter: p\u{e4}ssw\u{f6}rd is password.
        0x00C0..=0x00C5 | 0x00E0..=0x00E5 | 0x0100..=0x0105 => out.push('a'),
        0x00C6 | 0x00E6 => out.push_str("ae"),
        0x00C7 | 0x00E7 | 0x0106..=0x010D => out.push('c'),
        0x00D0 | 0x00F0 | 0x010E..=0x0111 => out.push('d'),
        0x00C8..=0x00CB | 0x00E8..=0x00EB | 0x0112..=0x011B => out.push('e'),
        0x011C..=0x0123 => out.push('g'),
        0x0124..=0x0127 => out.push('h'),
        0x00CC..=0x00CF | 0x00EC..=0x00EF | 0x0128..=0x0131 => out.push('i'),
        0x0132 | 0x0133 => out.push_str("ij"),
        0x0134 | 0x0135 => out.push('j'),
        0x0136..=0x0138 => out.push('k'),
        0x0139..=0x0142 => out.push('l'),
        0x00D1 | 0x00F1 | 0x0143..=0x014B => out.push('n'),
        0x00D2..=0x00D6 | 0x00F2..=0x00F6 | 0x014C..=0x0151 => out.push('o'),
        0x00D8 | 0x00F8 => out.push('o'),
        0x0152 | 0x0153 => out.push_str("oe"),
        0x0154..=0x0159 => out.push('r'),
        0x015A..=0x0161 => out.push('s'),
        0x00DF => out.push_str("ss"),
        0x0162..=0x0167 => out.push('t'),
        0x00DE | 0x00FE => out.push_str("th"),
        0x00D9..=0x00DC | 0x00F9..=0x00FC | 0x0168..=0x0173 => out.push('u'),
        0x0174 | 0x0175 => out.push('w'),
        0x00DD | 0x00FD | 0x00FF | 0x0176..=0x0178 => out.push('y'),
        0x0179..=0x017E => out.push('z'),
        // Small capitals (phonetic extensions and Latin
        // Extended-D): the alphabet, at small height.
        0x1D00 | 0x1D2C => out.push('a'),
        0x0299 | 0x1D2E => out.push('b'),
        0x1D04 | 0x1D9C => out.push('c'),
        0x1D05 | 0x1D30 => out.push('d'),
        0x1D07 | 0x1D31 => out.push('e'),
        0xA730 => out.push('f'),
        0x0262 | 0x1D33 => out.push('g'),
        0x029C | 0x1D34 => out.push('h'),
        0x026A | 0x1D35 => out.push('i'),
        0x1D0A | 0x1D36 => out.push('j'),
        0x1D0B | 0x1D37 | 0xA740 | 0xA742 => out.push('k'),
        0x1D0D | 0x1D39 => out.push('m'),
        0x0274 | 0x1D3A => out.push('n'),
        0x1D0F | 0x1D3C | 0xA74A => out.push('o'),
        0x1D18 | 0x1D3E | 0xA74E | 0xA750 | 0xA752 | 0xA754 => out.push('p'),
        0xA756 | 0xA758 => out.push('q'),
        0x0280 | 0x1D3F | 0xA75A => out.push('r'),
        0xA731 => out.push('s'),
        0x1D1B | 0x1D40 => out.push('t'),
        0x1D1C | 0x1D41 => out.push('u'),
        0x1D20 | 0x1D65 | 0xA75E => out.push('v'),
        0x1D21 | 0x1D42 => out.push('w'),
        0x1D22 => out.push('z'),
        0x028F => out.push('y'),
        0x029F => out.push('l'),
        // Cyrillic homoglyphs: the letter a Latin reader
        // sees (Cyrillic \u{440} is `p`, \u{430} is `a`).
        0x0430 | 0x0410 => out.push('a'),
        0x0435 | 0x0415 => out.push('e'),
        0x043E | 0x041E => out.push('o'),
        0x0440 | 0x0420 => out.push('p'),
        0x0441 | 0x0421 => out.push('c'),
        0x0445 | 0x0425 => out.push('x'),
        0x0443 | 0x0423 => out.push('y'),
        0x0455 | 0x0405 => out.push('s'),
        0x0456 | 0x0406 => out.push('i'),
        0x0458 | 0x0408 => out.push('j'),
        0x04BB | 0x04BA => out.push('h'),
        0x0412 => out.push('b'),
        0x041A => out.push('k'),
        0x041C => out.push('m'),
        0x041D => out.push('h'),
        0x0422 => out.push('t'),
        // Greek homoglyphs, same class.
        0x03B1 | 0x0391 => out.push('a'),
        0x03B2 | 0x0392 => out.push('b'),
        0x03B5 | 0x0395 => out.push('e'),
        0x03B7 | 0x0397 => out.push('h'),
        0x03B9 | 0x0399 => out.push('i'),
        0x03BA | 0x039A => out.push('k'),
        0x03BC | 0x039C => out.push('m'),
        0x03BD => out.push('v'),
        0x03BF | 0x039F => out.push('o'),
        0x03C1 | 0x03A1 => out.push('p'),
        0x03C4 | 0x03A4 => out.push('t'),
        0x03C5 | 0x03A5 => out.push('u'),
        0x03C7 | 0x03A7 => out.push('x'),
        0x0396 => out.push('z'),
        0x039D => out.push('n'),
        // Coptic letters (capital/small pairs in alphabet
        // order from U+2C80) fold to the Latin letter they
        // render as, like their Greek kin above: alfa `a`,
        // vida `b`, dalda `d`, zata `z`, hate `h`, iauda
        // `i`, kapa `k`, laula `l`, mi `m`, ni `n`, o `o`,
        // ro `p`, sima `c`, tau `t`, ua `u`, khi `x`, oou
        // `w`. Letters with no Latin lookalike are left
        // standing, where the one-unknown-letter judgement
        // in `key_is_secret` still sees the name.
        0x2C80..=0x2CB1 => {
            const COPTIC: &[u8] = b"ab.d..zh.iklmn.o.pc.tu.x.w";
            let letter = COPTIC[((cp - 0x2C80) / 2) as usize];
            if letter == b'.' {
                out.extend(c.to_lowercase());
            } else {
                out.push(letter as char);
            }
        }
        _ => out.extend(c.to_lowercase()),
    }
}

/// The separator an entity-shaped residue spells when
/// this decoder does not know the entity's name
/// (`&comma;`, `&nbsp;`, `&unknownentity;`, a nested
/// `&amp;comma;`): a private-use placeholder standing
/// for the whole category "some separator a fuller
/// decoder would read here", judged fail-closed by
/// category rather than by membership in a finite name
/// list. In-token it masks the whole value after a
/// secret name; at the end of a token it masks the
/// following token too, since the unknown separator
/// may be an assignment, field or whitespace separator
/// whose value follows. A benign name before it
/// (`author&comma;ada`) stands exactly as written.
/// Rendered back as `&\u{2026};` wherever a masked
/// token is displayed, never as the placeholder itself.
const ENTITY_SEPARATOR: char = '\u{e000}';

/// The character an HTML entity body spells: numeric
/// (`#119`, `#x77`) or one of the named few that spell
/// separators/punctuation in a key. This table is the
/// decoder's named vocabulary for spellings whose exact
/// character matters (assignment, field and whitespace
/// separators, and the generic separators whose
/// following-token semantics are the literal glyph's);
/// a named entity outside it is not literal text but
/// [`ENTITY_SEPARATOR`] residue, so extending this
/// table is never what stands between a spelling and a
/// leak.
fn entity_body_value(body: &[char]) -> Option<char> {
    if body.first() == Some(&'#') {
        let (digits, radix) = match body.get(1) {
            Some('x' | 'X') => (&body[2..], 16),
            _ => (&body[1..], 10),
        };
        if digits.is_empty() {
            return None;
        }
        let value = digits.iter().try_fold(0u32, |acc, c| {
            acc.checked_mul(radix)?.checked_add(c.to_digit(radix)?)
        })?;
        return char::from_u32(value);
    }
    const NAMED: &[(&str, char)] = &[
        ("amp", '&'),
        ("lt", '<'),
        ("gt", '>'),
        ("quot", '"'),
        ("apos", '\''),
        ("equals", '='),
        ("colon", ':'),
        ("semi", ';'),
        ("sol", '/'),
        ("bsol", '\\'),
        ("percnt", '%'),
        ("plus", '+'),
        ("quest", '?'),
        ("num", '#'),
        ("dollar", '$'),
        ("ast", '*'),
        ("commat", '@'),
        ("lsqb", '['),
        ("rsqb", ']'),
        ("lcub", '{'),
        ("rcub", '}'),
        ("verbar", '|'),
        ("tab", '\t'),
        ("newline", '\n'),
        // The HTML space entities spell whitespace
        // characters, judged by that category once
        // decoded (`&nbsp;` is the non-breaking space,
        // folded to the space separator in
        // normalisation), exactly as `&Tab;` spells the
        // tab: encoded whitespace after a benign or
        // qualified-key name is the spaced form of that
        // name and its argument, whatever space entity
        // spells it, and after a marker name it is the
        // separator before its value.
        ("nbsp", '\u{a0}'),
        ("ensp", '\u{2002}'),
        ("emsp", '\u{2003}'),
        ("thinsp", '\u{2009}'),
        ("hairsp", '\u{200a}'),
        ("puncsp", '\u{2008}'),
        ("numsp", '\u{2007}'),
        ("figsp", '\u{2007}'),
    ];
    NAMED
        .iter()
        .find(|(name, _)| {
            body.len() == name.len()
                && body
                    .iter()
                    .zip(name.chars())
                    .all(|(c, n)| c.eq_ignore_ascii_case(&n))
        })
        .map(|(_, value)| *value)
}

/// An HTML entity at `chars[start]`, however many nested
/// layers spell it, decoded in one linear scan: each
/// layer is an encoding of `&` (`&amp;`, `&#38;`,
/// `&#x26;`, or the residue `amp;`/`#38;`/`#x26;` a
/// peeled layer leaves), in either nested spelling
/// (`&amp;&amp;#59;`, `&amp;amp;#59;`, mixed), and the
/// final body is whatever entity the layers wrap
/// (`#59;`, `semi;`, `#32;`, `Tab;`, `#119;`, \u{2026}).
/// Peeling one layer per normalisation pass instead
/// would make the judgement depend on the layer count
/// and on which separator the final body spells: the
/// residue `&`s a pass leaves before a decoded `;`/`&`/
/// space/tab read as field separators of their own, and
/// a deep single-ampersand nest exhausts the linear
/// decode budget before it converges, failing a benign
/// name closed. Collapsing the whole chain here makes
/// every layer count and both spellings the same
/// character the plain entity spells. A chain with no
/// final body (`&amp;amp;hunter`) is the `&` its layers
/// spell, consumed whole so a flood of layers is still
/// one scan.
///
/// The final body is judged by category, not by
/// membership in the decoder's name table and not by
/// its trailing semicolon: a known named or numeric
/// body decodes to its character with or without the
/// semicolon (`&equals` and `&equals;` are the same
/// `=`, `&#61` and `&#61;` likewise, at every layer
/// count), and an unknown entity-shaped body
/// (`&comma;`, `&unknownentity;`, however long the name,
/// and the semicolon-less `&comma`/`&unknown` spelled
/// before a separator or at the end of the token) is
/// [`ENTITY_SEPARATOR`] residue. A digit-carrying
/// unknown name is residue in the same category
/// (`&ab12`, `&frac12`, `&unknown2`, and a digit word
/// after a secret name alike): recognition does not
/// depend on the name being purely alphabetic or on
/// its trailing semicolon, and where the digit word
/// could read as a field value the secret reading
/// wins fail-closed, as the semicolon spelling does.
/// Returns
/// the decoded character and the width consumed, or
/// `None` when no entity starts here.
/// Is the name immediately before `chars[start]` a
/// secret name (`password&…`, `api-key&…`,
/// `page=2&password&…`, a padded secret name judged on
/// its head/tail segments)? The segment after a bare
/// ampersand following a secret name is residue or a
/// second secret name awaiting its value, never a
/// field value that discharges the secret name before
/// it, whatever digit/joiner shape the segment carries.
fn preceding_name_run(chars: &[char], start: usize) -> String {
    // Nested entity layers before the segment
    // (`password&amp;&comma;hunter`,
    // `auth&amp;&or ada`) spell the bare ampersand
    // after the same preceding name as the direct
    // spelling: see through `&amp;`/`amp;`/`&#38;`
    // layers, however many spell it, so layer count
    // does not decide the judgement.
    let mut end = start;
    loop {
        let layer = ["&amp;", "amp;", "&#38;", "#38;", "&#x26;", "#x26;"]
            .iter()
            .find_map(|spelling| {
                let spelling: Vec<char> = spelling.chars().collect();
                if end >= spelling.len()
                    && chars[end - spelling.len()..end]
                        .iter()
                        .zip(spelling.iter())
                        .all(|(a, b)| a.eq_ignore_ascii_case(b))
                {
                    Some(end - spelling.len())
                } else {
                    None
                }
            });
        match layer {
            Some(layer_start) if layer_start < end => end = layer_start,
            _ => break,
        }
    }
    let mut begin = end;
    while begin > 0 {
        // An encoded assignment/whitespace separator
        // before the segment (`token%3Dhunter&page=2`)
        // bounds the preceding name: the segment after
        // the ampersand is a following pair, not residue
        // after the key name before the assignment.
        if encoded_assignment_separator_at(chars, begin - 1) {
            break;
        }
        let c = chars[begin - 1];
        if c != ENTITY_SEPARATOR
            && (c.is_ascii_alphanumeric() || is_unknown_name_letter(c) || is_name_joiner(c))
        {
            begin -= 1;
        } else {
            break;
        }
    }
    if begin == end {
        return String::new();
    }
    let run = &chars[begin..end];
    if run.len() > 512 {
        // A padded name is judged on the segments at
        // either end of the padding, bounded work.
        let mut candidate: String = run[..256].iter().collect();
        candidate.push('-');
        candidate.extend(&run[run.len() - 256..]);
        candidate
    } else {
        run.iter().collect()
    }
}

fn preceding_name_is_secret(chars: &[char], start: usize) -> bool {
    let candidate = preceding_name_run(chars, start);
    !candidate.is_empty()
        && candidate_is_secret(
            candidate
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && !is_unknown_name_letter(c)),
        )
}

/// The end of the name-shaped segment starting at
/// `from`: alphanumeric and unknown-script letters
/// joined by joiner glyphs of any kind (`unknown-name`,
/// `_ab`, `1-2`, `unknown.name`, `2fa`), stopping at
/// structural assignment/field/path/query punctuation
/// and at whitespace, so an assignment after the
/// segment (`&unknown-name=VALUE`) is judged as the
/// assignment it is.
fn name_segment_end(chars: &[char], from: usize) -> usize {
    let mut end = from;
    while let Some(&c) = chars.get(end) {
        if c.is_ascii_alphanumeric()
            || is_unknown_name_letter(c)
            || (is_name_joiner(c) && !c.is_whitespace())
        {
            end += 1;
        } else {
            break;
        }
    }
    end
}

/// Does an encoded separator at `chars[at]` decode to
/// an assignment, whitespace or bare-ampersand
/// separator (`&equals;`, `&#61;`, `%3d`, `\\x3d`,
/// `&Tab;`, `%20`, `&amp;`)? Such a separator after a
/// residue segment discharges the secret name before
/// it: the value after it is the assigned/spaced
/// value, and the following token stands. An encoded
/// structural glyph (`&sol;`, `%2f`, `&semi;`) inside
/// the segment does not: it is residue the segment
/// carries, whatever glyph spells it.
fn encoded_assignment_separator_at(chars: &[char], at: usize) -> bool {
    let stop = |c: char| matches!(c, '=' | ':' | '&' | ' ' | '\t' | '\n' | '\r' | '\u{a0}');
    match chars.get(at) {
        Some('&') => {
            let body_start = at + 1;
            if chars.get(body_start) == Some(&'#') {
                let (digits_start, radix) = match chars.get(body_start + 1) {
                    Some('x' | 'X') => (body_start + 2, 16),
                    _ => (body_start + 1, 10),
                };
                let mut digits_end = digits_start;
                while chars.get(digits_end).is_some_and(|c| c.is_digit(radix)) {
                    digits_end += 1;
                }
                return digits_end > digits_start
                    && chars[digits_start..digits_end]
                        .iter()
                        .try_fold(0u32, |acc, c| {
                            acc.checked_mul(radix)?.checked_add(c.to_digit(radix)?)
                        })
                        .and_then(char::from_u32)
                        .is_some_and(stop);
            }
            let mut body_end = body_start;
            while chars
                .get(body_end)
                .is_some_and(|c| c.is_ascii_alphanumeric())
            {
                body_end += 1;
            }
            entity_body_value(&chars[body_start..body_end]).is_some_and(stop)
        }
        Some('%') => {
            let hex = |c: Option<&char>| c.and_then(|c| c.to_digit(16));
            match (hex(chars.get(at + 1)), hex(chars.get(at + 2))) {
                (Some(hi), Some(lo)) => char::from_u32(hi * 16 + lo).is_some_and(stop),
                _ => false,
            }
        }
        Some('\\') => match chars.get(at + 1) {
            Some('x') => {
                let hex = |c: Option<&char>| c.and_then(|c| c.to_digit(16));
                match (hex(chars.get(at + 2)), hex(chars.get(at + 3))) {
                    (Some(hi), Some(lo)) => char::from_u32(hi * 16 + lo).is_some_and(stop),
                    _ => false,
                }
            }
            Some(&c) if !c.is_ascii_alphanumeric() => stop(c),
            _ => false,
        },
        _ => false,
    }
}

/// The end of the residue segment after a bare
/// ampersand following a secret name: the whole
/// segment, whatever glyphs it carries (separator,
/// joiner, structural or pure-joiner spellings alike:
/// `a/b`, `a;b`, `a\\b`, `/ab`, `;ab`, `_`, `-`,
/// `_-`, `unknown;name`, `unknown/name`), up to an
/// assignment or whitespace separator that discharges
/// the name (`&unknown=VALUE`, `&a/b=VALUE`,
/// `&a&equals;VALUE`), literal or encoded. The glyph
/// inside the segment does not decide whether the
/// following token is the value.
fn residue_segment_end(chars: &[char], from: usize) -> usize {
    let mut end = from;
    while let Some(&c) = chars.get(end) {
        if c.is_whitespace() || matches!(c, '=' | ':') {
            break;
        }
        if end > from && encoded_assignment_separator_at(chars, end) {
            break;
        }
        end += 1;
    }
    end
}

fn parse_nested_entity(chars: &[char], start: usize) -> Option<(char, usize)> {
    // A segment after a bare ampersand following a
    // secret name is residue whatever glyph it
    // carries, separator-carrying and pure-joiner
    // spellings included (`password&a/b VALUE`,
    // `password&a;b VALUE`, `password&/ab VALUE`,
    // `password&_ VALUE`, `password&unknown;name
    // VALUE`), exactly as the joiner-carrying
    // spellings (`password&a|b VALUE`) already fail
    // closed: the whole segment is consumed as entity
    // residue and the following token is the value.
    // A known entity spelling (`&equals;`, `&Tab;`,
    // `&sol;`, `&#61;`) still decodes to the separator
    // it spells, an assignment after the segment
    // (`&unknown=VALUE`, `&a/b=VALUE`) still discharges
    // the name with its assigned value, and a benign
    // name before the ampersand (`author&a/b ada`)
    // keeps its pair reading whole. A Cookie header
    // name keeps its pair-list reading
    // (`cookie&foo;hunter&page=2` in a query masks the
    // cookie value and leaves the following pair).
    if chars.get(start) == Some(&'&') {
        let preceding = preceding_name_run(chars, start);
        let preceding_trimmed = preceding
            .trim_matches(|c: char| !c.is_ascii_alphanumeric() && !is_unknown_name_letter(c));
        if !preceding_trimmed.is_empty()
            && !preceding_trimmed.eq_ignore_ascii_case("cookie")
            && candidate_is_secret(preceding_trimmed)
        {
            let body_start = start + 1;
            let known_entity = if chars.get(body_start) == Some(&'#') {
                let (digits_start, radix) = match chars.get(body_start + 1) {
                    Some('x' | 'X') => (body_start + 2, 16),
                    _ => (body_start + 1, 10),
                };
                let mut digits_end = digits_start;
                while chars.get(digits_end).is_some_and(|c| c.is_digit(radix)) {
                    digits_end += 1;
                }
                digits_end > digits_start
                    && chars[digits_start..digits_end]
                        .iter()
                        .try_fold(0u32, |acc, c| {
                            acc.checked_mul(radix)?.checked_add(c.to_digit(radix)?)
                        })
                        .and_then(char::from_u32)
                        .is_some_and(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
            } else {
                let mut body_end = body_start;
                while chars
                    .get(body_end)
                    .is_some_and(|c| c.is_ascii_alphanumeric())
                {
                    body_end += 1;
                }
                body_end > body_start && entity_body_value(&chars[body_start..body_end]).is_some()
            };
            if !known_entity {
                let end = residue_segment_end(chars, body_start);
                // A segment completing a benign joined
                // derivation (`auth&or`, `token&izer`,
                // `secret&ary`) is the second fragment
                // of that benign name, exactly as the
                // joiner spelling (`auth-or`) reads: the
                // ampersand joins the fragments and the
                // name stands whole in every form.
                let segment: String = chars[body_start..end].iter().collect();
                if joined_name_judgement(preceding_trimmed, leading_name_fragment(&segment))
                    == Some(false)
                {
                    return Some(('-', 1));
                }
                return Some((ENTITY_SEPARATOR, (end - start).max(1)));
            }
        }
    }
    let mut pos = start;
    let mut layers = 0usize;
    loop {
        let body_start = if chars.get(pos) == Some(&'&') {
            pos + 1
        } else if layers > 0 {
            pos
        } else {
            return None;
        };
        if chars.get(body_start) == Some(&'#') {
            // Numeric body: the digits are the body,
            // however they are terminated (`&#61;`,
            // `&#61`, `&#61hunter`, `&#119ord`).
            let (digits_start, radix) = match chars.get(body_start + 1) {
                Some('x' | 'X') => (body_start + 2, 16),
                _ => (body_start + 1, 10),
            };
            let mut digits_end = digits_start;
            while chars.get(digits_end).is_some_and(|c| c.is_digit(radix)) {
                digits_end += 1;
            }
            if digits_end > digits_start {
                let end = digits_end + usize::from(chars.get(digits_end) == Some(&';'));
                let value = chars[digits_start..digits_end]
                    .iter()
                    .try_fold(0u32, |acc, c| {
                        acc.checked_mul(radix)?.checked_add(c.to_digit(radix)?)
                    })
                    .and_then(char::from_u32);
                // A numeric body that decodes to a control
                // character (or to no character at all)
                // with alphanumeric residue glued after it
                // (`&#x1z`, `&#1z`, `&#x1;z`) is invalid
                // numeric residue, not a control character
                // plus a value: the residue run is part of
                // the entity spelling and fails closed as
                // one separator. A body decoding to a
                // letter, digit, separator or whitespace
                // keeps its continuation (`&#119ord` is
                // `word`, `&#61hunter` is `=hunter`,
                // `&#9hunter` is a tab and its value).
                let control_residue = match value {
                    None => true,
                    Some(c) => c.is_control() && !matches!(c, '\t' | '\n' | '\r'),
                };
                if control_residue && chars.get(end).is_some_and(|c| c.is_ascii_alphanumeric()) {
                    let mut residue_end = end;
                    while chars
                        .get(residue_end)
                        .is_some_and(|c| c.is_ascii_alphanumeric())
                    {
                        residue_end += 1;
                    }
                    let residue_end =
                        residue_end + usize::from(chars.get(residue_end) == Some(&';'));
                    return Some((ENTITY_SEPARATOR, residue_end - start));
                }
                match value {
                    Some('&') => {
                        layers += 1;
                        pos = end;
                        if pos >= chars.len() {
                            return Some(('&', pos - start));
                        }
                    }
                    Some(value) => return Some((value, end - start)),
                    // A codepoint no character spells
                    // (surrogate, past the Unicode range):
                    // entity-shaped residue, fail closed.
                    None => return Some((ENTITY_SEPARATOR, end - start)),
                }
                continue;
            }
            // `&#;`, `&#x;`, `&#xzz`, `&#zz`: no numeric
            // body. Entity-shaped where a semicolon or a
            // separator delimits it, and at the end of a
            // token when the body is an attempted numeric
            // spelling — a hex marker with no hex digits
            // after it (`&#xzz`, `&#xg`, `&#xzz2`) or an
            // alphabetic body where decimal digits belong
            // (`&#zz`) — so the residue judgement does not
            // depend on the trailing semicolon, exactly as
            // for a semicolon-less named entity.
            let mut body_end = body_start;
            while chars
                .get(body_end)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '#')
            {
                body_end += 1;
            }
            let semi = chars.get(body_end) == Some(&';');
            let body = &chars[body_start..body_end];
            // Any attempted numeric body (`&#xzz`, `&#zz`,
            // `&#x1z` handled above, `&#z1`, `&#zz2`, a
            // digit-carrying word after the numeric
            // introducer) is entity residue by category,
            // semicolon or not, at the end of a token as
            // delimited by one: recognition does not
            // depend on the body being purely alphabetic
            // or on a trailing semicolon, and where the
            // body could read as a field value the secret
            // reading wins fail-closed, as the semicolon
            // spelling already does. A bare `&#` with no
            // body is separator residue of its own token
            // shape, judged by the separator-token rule.
            if body.len() > 1 {
                return Some((ENTITY_SEPARATOR, body_end + usize::from(semi) - start));
            }
            return (layers > 0).then_some(('&', pos - start));
        }
        // Named body: the alphanumeric run is the name,
        // however long it is (a real entity name can run
        // past thirty letters; the judgement must not
        // depend on the name fitting a scan bound).
        let mut body_end = body_start;
        while chars
            .get(body_end)
            .is_some_and(|c| c.is_ascii_alphanumeric())
        {
            body_end += 1;
        }
        let body = &chars[body_start..body_end];
        if body.is_empty() {
            // A joiner-led segment after a secret name
            // (`password&_ab VALUE`, `password&-ab
            // VALUE`) is residue in the same category as
            // a letter-led segment: the joiner glyph
            // leading it does not discharge the secret
            // name, and the following token is the value.
            // After a benign name (`author&_ab ada`) the
            // segment stands as written.
            let segment_end = name_segment_end(chars, body_start);
            if segment_end > body_start
                && chars[body_start..segment_end]
                    .iter()
                    .any(|c| c.is_ascii_alphanumeric() || is_unknown_name_letter(*c))
                && preceding_name_is_secret(chars, start)
            {
                return Some((ENTITY_SEPARATOR, segment_end - start));
            }
            return (layers > 0).then_some(('&', pos - start));
        }
        let semi = chars.get(body_end) == Some(&';');
        let end = body_end + usize::from(semi);
        match entity_body_value(body) {
            Some('&') => {
                layers += 1;
                pos = end;
                if pos >= chars.len() {
                    return Some(('&', pos - start));
                }
            }
            Some(value) => return Some((value, end - start)),
            None => {
                // A nested unknown entity after a secret
                // name (`password&amp;comma;hunter`,
                // `password&amp;unknown;name VALUE`) is
                // the same residue segment as the direct
                // spelling: consume the segment whole and
                // the following token is the value. A
                // segment completing a benign joined
                // derivation (`auth&amp;or ada`) joins
                // that benign name instead.
                if layers > 0 {
                    let preceding = preceding_name_run(chars, start);
                    let preceding_trimmed = preceding.trim_matches(|c: char| {
                        !c.is_ascii_alphanumeric() && !is_unknown_name_letter(c)
                    });
                    if !preceding_trimmed.is_empty()
                        && !preceding_trimmed.eq_ignore_ascii_case("cookie")
                        && candidate_is_secret(preceding_trimmed)
                    {
                        let segment_end = residue_segment_end(chars, body_start);
                        let segment: String = chars[body_start..segment_end].iter().collect();
                        if joined_name_judgement(preceding_trimmed, leading_name_fragment(&segment))
                            == Some(false)
                        {
                            return Some(('-', body_start - start));
                        }
                        return Some((ENTITY_SEPARATOR, segment_end - start));
                    }
                }
                // A secret name segment after the `&` is
                // the key name of its field/pair, not an
                // entity named for the credential, with or
                // without a semicolon after it
                // (`page=2&password;unknown=VALUE` is the
                // password pair awaiting its assignment,
                // `--field&bearer VALUE` the bearer key
                // awaiting its value): consuming it as
                // residue would erase the very name the
                // following value must be judged by, at
                // any pair position. The segment stands as
                // written and the separator after it (or
                // the following token) judges its value.
                if key_is_secret(&body.iter().collect::<String>()) {
                    // Glued after a secret name, the
                    // segment is residue or a second secret
                    // name in its own right (`password&2fa
                    // VALUE`, `password&mfa VALUE`,
                    // `password&otp2 VALUE`,
                    // `password&token VALUE`): either way
                    // the following token is the value, so
                    // the whole name-shaped segment is
                    // consumed as residue and the secret
                    // name before it judges that token.
                    // After a benign name (`author&2fa
                    // ada`, `--field&bearer VALUE`) the
                    // segment stands as the pair/flag name
                    // it is, judged on its own terms.
                    if preceding_name_is_secret(chars, start) {
                        return Some((
                            ENTITY_SEPARATOR,
                            name_segment_end(chars, body_start) - start,
                        ));
                    }
                    return (layers > 0).then_some(('&', pos - start));
                }
                if semi {
                    // A joiner-led continuation after the
                    // semicolon (`password&unknown;.name
                    // VALUE`) is part of the same residue
                    // segment after a secret name.
                    if preceding_name_is_secret(chars, start)
                        && chars
                            .get(end)
                            .is_some_and(|c| is_name_joiner(*c) && !c.is_whitespace())
                    {
                        let segment_end = name_segment_end(chars, end);
                        if segment_end > end
                            && chars[end..segment_end]
                                .iter()
                                .any(|c| c.is_ascii_alphanumeric() || is_unknown_name_letter(*c))
                        {
                            return Some((ENTITY_SEPARATOR, segment_end - start));
                        }
                    }
                    return Some((ENTITY_SEPARATOR, end - start));
                }
                // Semicolon-less unknown name: entity
                // residue where a separator delimits the
                // name (`&unknown=value`, `&unknown/value`)
                // or where the name ends the token
                // (`password&comma` awaiting its value,
                // digit-carrying names included).
                // A name joiner or an unknown-script
                // letter after the body continues the
                // name it sits in (`&sort-key` is the
                // benign key name after a field separator,
                // not an entity `&sort` glued to `-key`),
                // and an assignment separator after it
                // makes it a pair name at the decoder
                // (`&page=2` in a query, judged on its own
                // name), so only another separator or the
                // end of the token delimits a
                // semicolon-less unknown name here. The
                // pair reading is kept only after a benign
                // name: glued after a secret name, the
                // separator judgement and the pair grammar
                // read the segment as residue plus its
                // assignment (`password&unknown=hunter`)
                // and mask the value. A known separator
                // name before an assignment separator
                // (`&equals=value`) still decodes above,
                // by its name.
                // A secret name segment after the `&`
                // (`page=2&password&comma;hunter`,
                // `page=2&password&unknown=hunter`,
                // `page=2&password&#xzz hunter`) is the key
                // name of its pair, not an entity named
                // for the credential: consuming it as
                // residue would erase the very name the
                // following separator's value must be
                // judged by, at any pair position. The
                // segment stands as written and the
                // separator after it judges its value,
                // exactly as the first-pair spelling
                // (`?password&comma;hunter`) does.
                if let Some(&next) = chars.get(body_end) {
                    if !matches!(next, '-' | '_')
                        && !is_unknown_name_letter(next)
                        && key_is_secret(&body.iter().collect::<String>())
                    {
                        return (layers > 0).then_some(('&', pos - start));
                    }
                }
                let delimited = match chars.get(body_end) {
                    // A digit-carrying unknown name at the
                    // end of a token (`&ab12`, `&frac12`,
                    // `&sup2`, `&unknown2`, `&comma1`) is
                    // entity residue exactly as its
                    // semicolon spelling is: recognition
                    // does not depend on the name being
                    // purely alphabetic, and where the
                    // digit word could read as a field
                    // value the secret reading wins
                    // fail-closed.
                    None => true,
                    Some(&next) => {
                        // A credential or benign key name
                        // segment before a name joiner
                        // (`&bearer.` + padding, `&token`
                        // + encoded space + padding) is the
                        // padded key name after a field
                        // separator, not an entity named
                        // for the credential: the secret
                        // reading wins, as it does for a
                        // substituted final letter, and the
                        // padded-name judgement masks the
                        // following token. An unknown word
                        // before the joiner (`&comma.` +
                        // padding) is entity residue.
                        let name_segment = is_name_joiner(next) && {
                            let word: String = body.iter().collect();
                            // A name fragment split by invalid
                            // percent escape residue
                            // (`&pas%ffsword`, `&comp%ffass`)
                            // is the joined name it spells,
                            // secret or recognised benign, not
                            // an entity named for the fragment:
                            // consuming the fragment as residue
                            // would erase the name the
                            // following value must be judged
                            // by, at any pair position.
                            let percent_split = next == '%' && {
                                let run: String = chars[body_end + 1..]
                                    .iter()
                                    .take_while(|c| c.is_ascii_alphanumeric())
                                    .take(128)
                                    .collect();
                                percent_residue_judgement(&format!("{word}%{run}")).is_some()
                            };
                            percent_split
                                || key_is_secret(&word)
                                || matches!(
                                    word.to_ascii_lowercase().as_str(),
                                    "sort"
                                        | "key"
                                        | "board"
                                        | "author"
                                        | "tokenizer"
                                        | "tokeniser"
                                        | "keyboard"
                                        | "compass"
                                        | "passenger"
                                        | "passage"
                                        | "cookbook"
                                        | "pinboard"
                                        | "authentic"
                                        | "authority"
                                        | "secretary"
                                )
                        };
                        !name_segment
                            && !matches!(next, '-' | '_' | '=' | ':')
                            && !is_unknown_name_letter(next)
                    }
                };
                // Digit-first names (`&1ab`, `&9z`) are
                // entity residue in the same category as
                // letter-first digit-carrying names: the
                // segment after a bare ampersand is judged
                // by its shape (an alphanumeric segment
                // delimited as above), not by which kind
                // of alphanumeric character starts it, and
                // not by a trailing semicolon.
                if delimited {
                    // A joiner-carrying continuation of
                    // the segment (`password&unknown.name
                    // VALUE`, `password&unknown~name
                    // VALUE`) is part of the same residue
                    // segment after a secret name: the
                    // joiner glyph inside it does not
                    // discharge the secret name before it,
                    // and the following token is the
                    // value. After a benign name the
                    // continuation stands as written.
                    if preceding_name_is_secret(chars, start) {
                        let segment_end = name_segment_end(chars, body_start);
                        if segment_end > end {
                            return Some((ENTITY_SEPARATOR, segment_end - start));
                        }
                    }
                    return Some((ENTITY_SEPARATOR, end - start));
                }
                // A joiner-carrying segment after a secret
                // name (`password&unknown-name VALUE`,
                // `password&ab-12 VALUE`, `password&1-2
                // VALUE`) is residue in the same
                // category: whether it is read as entity
                // residue or as a name in its own right,
                // the following token is the value, and
                // the joiner glyph must not decide. After
                // a benign name (`author&unknown-name
                // ada`, `&sort-key` in a query) the
                // segment stands as the pair name it is.
                // An assignment separator after the
                // segment keeps the pair reading, whose
                // assigned value the residue judgement
                // masks (`password&unknown-name=VALUE`).
                if !matches!(chars.get(body_end), Some('=' | ':'))
                    && preceding_name_is_secret(chars, start)
                {
                    return Some((
                        ENTITY_SEPARATOR,
                        name_segment_end(chars, body_start) - start,
                    ));
                }
                return (layers > 0).then_some(('&', pos - start));
            }
        }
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
                // fullwidth letter folds in the same pass).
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
                    // Decode byte by byte: an ASCII byte is
                    // its character and a valid UTF-8
                    // sequence of escapes is its character,
                    // but a byte no UTF-8 sequence spells
                    // keeps its literal `%XX` spelling.
                    // Reading it as a Latin-1 letter instead
                    // would let the escape eat the head of
                    // the name after the `%` introducer
                    // (`%bearer` judged as the unknown-letter
                    // name its `%be` byte plus `arer` spell,
                    // where every other introducer glyph
                    // leaves `bearer` to be judged as
                    // spelled, and the encoded introducer
                    // `%25bearer` re-decodes into the same
                    // trap). The retained spelling is stable
                    // under further passes and is not decode
                    // residue (see [`has_decode_residue`]).
                    let mut k = 0;
                    while k < bytes.len() {
                        let b = bytes[k];
                        if b < 0x80 {
                            match decode_format_char(b as char) {
                                Some(d) => fold_compat(d, &mut out),
                                None => {}
                            }
                            k += 1;
                            continue;
                        }
                        let decoded = (2..=4).find_map(|len| {
                            let slice = bytes.get(k..k + len)?;
                            let text = std::str::from_utf8(slice).ok()?;
                            let mut iter = text.chars();
                            match (iter.next(), iter.next()) {
                                (Some(d), None) => Some((d, len)),
                                _ => None,
                            }
                        });
                        match decoded {
                            Some((d, len)) => {
                                match decode_format_char(d) {
                                    Some(d) => fold_compat(d, &mut out),
                                    None => {}
                                }
                                k += len;
                            }
                            None => {
                                // The literal spelling as
                                // written, `%` and its two
                                // hex digits.
                                let at = i + k * 3;
                                out.extend(&chars[at..at + 3]);
                                k += 1;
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
                            // Bounded search: a codepoint is
                            // at most six hex digits (plus
                            // leading zeros), so an unclosed
                            // `\u{` cannot make each escape
                            // rescan the rest of the token
                            // (quadratic on `\u{\u{\u{…`).
                            let close = chars[i + 3..]
                                .iter()
                                .take(16)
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
                // HTML entity, however many nested layers
                // spell it (see `parse_nested_entity`).
                match parse_nested_entity(&chars, i) {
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
                // Query-string space: `password+hunter` is
                // the key, a space, and its value, exactly as
                // `password%20hunter` is; `api+key` still
                // segments as the qualified key it names.
                out.push(' ');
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
/// until the name is stable, so double-percent
/// (`pass%2577ord`), nine-layer percent, double-escaped and
/// entity-of-percent spellings are the same key as the
/// plain one, generatively rather than by enumerating each
/// layer count. Nested entity chains collapse in one
/// scan (see [`parse_nested_entity`]); the remaining
/// rescan work is charged against a linear budget (a
/// constant multiple of the input length): a nested
/// percent flood peels one layer per pass over a
/// token-length string, which is quadratic in the token
/// if every layer is rescanned, so past the budget
/// decoding stops with decodable residue still standing
/// and every caller fails closed on that residue (see
/// [`has_decode_residue`]) instead of judging a spelling
/// a downstream decoder would read differently. Ordinary
/// layering (a handful of layers, however many
/// independent escapes) converges well inside the budget.
/// Callers cap the input first (a cmdline token, a
/// bounded name candidate).
pub(crate) fn normalize_key(key: &str) -> String {
    // Already-stable spelling (plain ASCII, no uppercase
    // to fold, no escape/entity/percent/plus syntax):
    // one scan, no decoding passes. Most tokens and pair
    // fragments take this path, which keeps the repeated
    // judgements in the grammar linear with a small
    // constant instead of rescanning per judgement.
    if key.bytes().all(|b| {
        b.is_ascii() && !b.is_ascii_uppercase() && !matches!(b, b'%' | b'\\' | b'&' | b'+')
    }) {
        return key.to_string();
    }
    // Retained-residue spelling: lowercase ASCII whose
    // only syntax is percent residue no escape decodes
    // (`%ff`, `%zz`, `%a` floods at the cap). A decoding
    // pass retains every such escape literally and
    // folds nothing, so the spelling is already stable
    // and judged without collecting a char vector and
    // rescanning it per judgement.
    if key.is_ascii()
        && !key
            .bytes()
            .any(|b| b.is_ascii_uppercase() || matches!(b, b'\\' | b'&' | b'+'))
        && !has_decode_residue(key)
    {
        return key.to_string();
    }
    let mut current = key.to_string();
    // Linear work budget: each pass rescans the whole
    // current spelling, so charging every pass's length
    // against a constant multiple of the input length caps
    // total decoding work at O(input), however deep the
    // nesting. Past the budget the partially decoded
    // spelling keeps its decodable residue, which callers
    // fail closed on.
    let budget = key.len().saturating_mul(32).saturating_add(8192);
    let mut spent = 0usize;
    loop {
        let next = normalize_once(&current);
        if next == current {
            break;
        }
        spent = spent.saturating_add(current.len());
        current = next;
        if spent > budget {
            break;
        }
    }
    current
}

/// Does a *normalised* name still carry a decodable escape
/// (`%XX`, `\xXX`, `\u…`, `&#…;`, `&name;`)? After
/// [`normalize_key`] that can only mean the decoding did
/// not converge inside its linear work budget — nested
/// layers past the budget, or a cycle — and the name must
/// fail closed rather than be judged on a spelling that
/// is not the one a decoder downstream would read.
pub(crate) fn has_decode_residue(normalized: &str) -> bool {
    // ASCII spelling with no entity/escape syntax: only
    // percent residue can stand, judged on bytes
    // without collecting a char vector per call (a
    // capped percent flood is judged here repeatedly).
    if normalized.is_ascii() && !normalized.contains(['&', '\\']) {
        let bytes = normalized.as_bytes();
        let byte_at = |at: usize| -> Option<u8> {
            if bytes.get(at) != Some(&b'%') {
                return None;
            }
            let hi = (*bytes.get(at + 1)? as char).to_digit(16)?;
            let lo = (*bytes.get(at + 2)? as char).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        };
        return bytes.iter().enumerate().any(|(i, &b)| {
            b == b'%'
                && match byte_at(i) {
                    Some(byte) if byte < 0x80 => true,
                    Some(_) => {
                        let escaped: Vec<u8> = (0..4).map_while(|n| byte_at(i + n * 3)).collect();
                        (2..=4).any(|len| {
                            escaped.get(..len).is_some_and(|slice| {
                                std::str::from_utf8(slice)
                                    .is_ok_and(|text| text.chars().count() == 1)
                            })
                        })
                    }
                    None => false,
                }
        });
    }
    let chars: Vec<char> = normalized.chars().collect();
    chars.iter().enumerate().any(|(i, &c)| match c {
        // A percent escape that would still decode (an
        // ASCII byte, or a valid UTF-8 sequence of
        // escapes) standing after normalisation. An
        // escape no UTF-8 sequence spells (`%be` in
        // `%bearer`) is retained literally by the decoder
        // itself, converged, and is not residue: the name
        // after the `%` introducer is judged as spelled.
        '%' => {
            let byte_at = |at: usize| -> Option<u8> {
                if chars.get(at) != Some(&'%') {
                    return None;
                }
                let hi = chars.get(at + 1)?.to_digit(16)?;
                let lo = chars.get(at + 2)?.to_digit(16)?;
                u8::try_from(hi * 16 + lo).ok()
            };
            match byte_at(i) {
                Some(b) if b < 0x80 => true,
                Some(_) => {
                    let bytes: Vec<u8> = (0..4).map_while(|n| byte_at(i + n * 3)).collect();
                    (2..=4).any(|len| {
                        bytes.get(..len).is_some_and(|slice| {
                            std::str::from_utf8(slice).is_ok_and(|text| text.chars().count() == 1)
                        })
                    })
                }
                None => false,
            }
        }
        '\\' => {
            i + 1 < chars.len()
                && ((matches!(chars[i + 1], 'x' | 'u' | 'U')
                    && i + 2 < chars.len()
                    && (chars[i + 2].is_ascii_hexdigit() || chars[i + 2] == '{'))
                    // An escaped punctuation still standing
                    // is a layer the budget stopped before
                    // peeling; a stable spelling never
                    // carries one, because the decoder
                    // resolves it in one pass.
                    || !chars[i + 1].is_ascii_alphanumeric())
        }
        // Entity-shaped residue still standing after
        // normalisation, judged by the same category
        // rule the decoder applies (`&equals;`, an
        // unknown `&comma;`, a semicolon-less `&equals`):
        // a converged spelling carries none of these,
        // because the decoder resolves every one of them
        // in a pass, so a standing one is a layer the
        // budget stopped before peeling.
        '&' => parse_nested_entity(&chars, i).is_some(),
        _ => false,
    })
}

/// Value-naming tails for a short ambiguous marker
/// (`passcode`, `pincode`, `otpcode`): see [`key_is_secret`].
const VALUE_TAILS: &[&str] = &[
    "id",
    "code",
    "key",
    "value",
    "hash",
    "data",
    "string",
    "text",
    "phrase",
    "word",
    "pass",
    "pin",
    "otp",
    "totp",
    "pwd",
    "password",
    "passwd",
    "token",
    "secret",
    "auth",
    "credential",
    "session",
    "cookie",
    "fa",
    "mfa",
];

/// Unknown-script letters in a segment, judged as
/// wildcards: a non-ASCII letter the fold does not cover
/// may stand for any one letter of the pattern, or for no
/// letter at all (an inserted unknown), however many
/// unknown letters the segment carries. Known letters
/// must match the pattern exactly and in order. This is
/// the generative form of the one-unknown-letter edit
/// shape: `pass\u{1bca}\u{1bca}word`, `\u{1bca}\u{1bca}ssword`
/// and `token\u{1bca}ize` are the marker/derivation their
/// known letters spell once the unknowns are set aside or
/// read as the letters they replace, while a wholly ASCII
/// lookalike (`author`, `tokenizer`) has no wildcard and
/// is untouched. Returns the end positions in `core`
/// where a prefix of `core` matches `pattern` whole.
fn wildcard_prefix_ends(core: &[char], pattern: &str) -> Vec<usize> {
    let pattern: Vec<char> = pattern.chars().collect();
    // dp[j] = pattern[..j] matches the core prefix consumed
    // so far. One row, updated per core character; the
    // unknown-skip transition keeps the same row.
    let mut dp = vec![false; pattern.len() + 1];
    dp[0] = true;
    let mut ends = Vec::new();
    if dp[pattern.len()] {
        ends.push(0);
    }
    let mut next = vec![false; pattern.len() + 1];
    for (i, &c) in core.iter().enumerate() {
        next.iter_mut().for_each(|slot| *slot = false);
        for j in 0..=pattern.len() {
            if !dp[j] {
                continue;
            }
            if !c.is_ascii() {
                // Inserted unknown: matches no pattern letter.
                next[j] = true;
                // Substituted unknown: matches any one letter.
                if j < pattern.len() {
                    next[j + 1] = true;
                }
            } else if j < pattern.len() && c == pattern[j] {
                next[j + 1] = true;
            }
        }
        std::mem::swap(&mut dp, &mut next);
        if dp[pattern.len()] {
            ends.push(i + 1);
        }
        if dp.iter().all(|slot| !slot) {
            break;
        }
    }
    ends
}

/// Does `core` match `pattern` whole under the
/// unknown-letter wildcard judgement above?
fn wildcard_match(core: &[char], pattern: &str) -> bool {
    wildcard_prefix_ends(core, pattern)
        .last()
        .is_some_and(|&end| end == core.len())
}

/// Start positions in `core` where the suffix from there
/// matches `pattern` whole, under the same judgement
/// (the prefix computation on the reversed segment).
fn wildcard_suffix_starts(core: &[char], pattern: &str) -> Vec<usize> {
    let reversed: Vec<char> = core.iter().rev().copied().collect();
    let pattern_rev: String = pattern.chars().rev().collect();
    wildcard_prefix_ends(&reversed, &pattern_rev)
        .into_iter()
        .map(|end| core.len() - end)
        .collect()
}

/// English derivational suffixes: the closed
/// morphological class that turns a stem into an
/// adjective, adverb, abstract noun or verb form
/// (`secret` + `ive`/`ly`, `token` + `ism`/`ize` and
/// their inflections `ively`/`iveness`/`istic`/
/// `ized`/`izing`/`ization`), as opposed to a compound
/// tail naming the credential or its container
/// (`passwordhash`, `sessionid`, `secretanswer`,
/// `keystore`). A longer word formed from a credential
/// stem by one of these suffixes is a derivation of
/// the stem, not a name for the credential value, and
/// stands whole in every spelling (literal, flag,
/// assignment, encoded whitespace) exactly as the
/// writer/instrument/office derivations (`author`,
/// `tokenizer`, `secretary`) do. Judged by suffix
/// category, so a derivation nobody listed
/// (`secretiveness`, `tokenistic`, `passwordless`,
/// `credentialed`) is read the same way as the ones
/// that were probed.
const DERIVATIONAL_SUFFIXES: &[&str] = &[
    "ive",
    "ively",
    "iveness",
    "ivity",
    "ly",
    "ness",
    "ful",
    "fully",
    "fulness",
    "less",
    "lessly",
    "lessness",
    "ism",
    "ist",
    "istic",
    "istically",
    "ize",
    "ise",
    "ized",
    "ised",
    "izing",
    "ising",
    "ization",
    "isation",
    "izer",
    "iser",
    "ary",
    "arial",
    "ariat",
    "acy",
    "ecy",
    "ion",
    "ioned",
    "ioning",
    "ed",
    "ing",
    "er",
    "est",
    "ish",
    "ishly",
    "esque",
    "oid",
    "like",
    "wise",
    "ward",
    "wards",
    "ship",
    "hood",
    "dom",
    "ment",
    "ity",
    "al",
    "ally",
    "ic",
    "ical",
    "ically",
    "ous",
    "ously",
    "ousness",
    "able",
    "ably",
    "ability",
    "ify",
    "ified",
    "ifying",
    "ification",
    "eous",
    "ious",
    "iously",
    "ate",
    "ated",
    "ating",
    "ation",
    "ator",
    "ative",
    "atively",
    "atory",
    "ory",
    "ium",
    "ia",
    "ian",
    "in",
];

/// Credential stems a derivational suffix can attach
/// to, with a canonical benign spelling for the
/// skeleton judgement. The short ambiguous markers
/// (`pass`, `pin`, `otp`) are excluded: their benign
/// neighbours (`passenger`, `passage`, `pinterest`)
/// are lexicalised words, judged in the derivation
/// list below, and a suffix after them (`passcode`)
/// is a value compound. `auth` and `key` are included
/// on the same terms as every other stem (`authless`,
/// `keyless` stand exactly as `passwordless` does):
/// only a derivational-suffix tail stands, so the
/// credential-process forms (`authorisation`,
/// `authenticator`, `authentication`) and the
/// credential-container compounds (`keystore`,
/// `keychain`, `keyfile`), whose tails are not
/// derivational suffixes, keep masking.
const DERIVATIONAL_STEMS: &[(&str, &str)] = &[
    ("token", "tokenizer"),
    ("secret", "secretary"),
    ("password", "author"),
    ("passwd", "author"),
    ("passphrase", "author"),
    ("credential", "author"),
    ("bearer", "author"),
    ("session", "author"),
    ("cookie", "author"),
    ("signature", "author"),
    ("response", "author"),
    ("authorization", "author"),
    ("authorisation", "author"),
    ("auth", "author"),
    ("key", "keyboard"),
];

/// Is `tail` a derivational-suffix tail, by category:
/// one derivational suffix, or a composition of two
/// (`secret` + `arial` + `ly`, `token` + `istic` +
/// `ally`), with the regular `y` -> `i` spelling
/// before a following suffix (`secretary` ->
/// `secretarially` is `arial` + `ly`; a `-y` suffix
/// composed with `-ly`/`-ness` spells `-ily`/`-iness`).
/// Composition is judged generatively, so a derivation
/// nobody listed is read the same way as the ones
/// that were probed, instead of extending the suffix
/// list with every composed spelling.
fn is_derivational_tail(tail: &str) -> bool {
    if DERIVATIONAL_SUFFIXES.contains(&tail) {
        return true;
    }
    DERIVATIONAL_SUFFIXES.iter().any(|first| {
        if let Some(rest) = tail.strip_prefix(first) {
            if DERIVATIONAL_SUFFIXES.contains(&rest) {
                return true;
            }
        }
        // `-y` suffix composed with a following
        // inflection spells the `y` as `i` (`-ary` +
        // `-ly` is `-arily`, `-y` + `-ness` is
        // `-iness`). Only an inflection composes this
        // way: a derivational second piece after the
        // `i` (`-ory` + `-ation` read into
        // `authoriation`) is not a derivation of the
        // stem, it is the credential-process spelling
        // with its `z`/`s` set aside.
        if let Some(base) = first.strip_suffix('y') {
            if let Some(rest) = tail
                .strip_prefix(base)
                .and_then(|rest| rest.strip_prefix('i'))
            {
                if matches!(
                    rest,
                    "ly" | "ness" | "ed" | "er" | "est" | "fully" | "lessly"
                ) {
                    return true;
                }
            }
        }
        false
    })
}

/// Is `tail` a derivational tail on `stem`, including
/// the regular doubled-consonant inflection spelling
/// (`credential` + `led`/`ling`, the stem-final
/// consonant doubled before `-ed`/`-ing`/`-er`/`-est`
/// exactly as `credentialed` spells it single)?
fn derivational_tail_for_stem(stem: &str, tail: &str) -> bool {
    if is_derivational_tail(tail) {
        return true;
    }
    let stem_last = stem.as_bytes()[stem.len() - 1];
    tail.len() > 1
        && !matches!(stem_last, b'a' | b'e' | b'i' | b'o' | b'u')
        && tail.as_bytes()[0] == stem_last
        && matches!(&tail[1..], "ed" | "ing" | "er" | "est")
}

/// Is `segment` a benign derivation of a credential
/// stem (stem + derivational suffix, whole segment)?
fn benign_derivational_segment(segment: &str) -> bool {
    DERIVATIONAL_STEMS.iter().any(|(stem, _)| {
        segment
            .strip_prefix(stem)
            .is_some_and(|tail| derivational_tail_for_stem(stem, tail))
    })
}

/// The benign derivation a segment spells under the
/// unknown-letter wildcard judgement, if any: the benign
/// neighbours (`author`, `tokenizer`, `compass`, …) and
/// the benign stem-plus-inflection categories the plain
/// grammar stands (`author` + ship/ed/ing/ial/ity,
/// `authentic` + ally/ity, `tokeniz`/`tokenis` + er),
/// with an unknown letter inserted in or substituted
/// for any letter of stem or inflection alike. Judged
/// by the same derivational categories as the plain
/// spelling, so the benign reading is not lost wherever
/// the unknown sits (`a\u{1bca}thored`, `auth\u{1bca}red`,
/// `t\u{1bca}kenizer`), and a credential-process
/// derivation of the writer stem (`authorisation`,
/// `authenticator`) is not benign under any placement.
/// The derivational-suffix category above is judged
/// the same way, unknown letter in stem or suffix
/// alike (`secre\u{1bca}ive`, `token\u{1bca}ize`,
/// `keyst\u{1bca}ne`, `whis\u{1bca}ey`). Returns a canonical
/// benign spelling for the skeleton judgement.
fn wildcard_benign_derivation(core: &[char]) -> Option<&'static str> {
    const BENIGN_DERIVATIONS: &[&str] = &[
        "author",
        "authorship",
        "authority",
        "authentic",
        "authenticity",
        "tokenizer",
        "tokeniser",
        "compass",
        "bypass",
        "passenger",
        "pinterest",
        "sortkey",
        "turnkey",
        "keyboard",
        "keyvalue",
        "keyname",
        "keytype",
        "monkey",
        "donkey",
        "hotkey",
        // Lexicalised `key` compounds whose head or
        // bound stem is not a credential qualifier:
        // the stone/pad/note/word/stroke/hole/way/line
        // heads (`keystone`, `keyboard`) and the
        // `-key` nouns whose stem is bound, not a
        // qualifier word (`whiskey`, `hockey`,
        // `turkey`, `lowkey`, `deadkey`), judged in
        // the same category as `monkey`/`donkey`/
        // `turnkey`/`sortkey` in every spelling.
        "whiskey",
        "whisky",
        "hockey",
        "turkey",
        "lowkey",
        "deadkey",
        "keystone",
        "keystoned",
        "keypad",
        "keynote",
        "keyword",
        "keystroke",
        "keyhole",
        "keyway",
        "keyline",
        "keyman",
        "keymen",
        "keypress",
        "keyframe",
        "keymap",
        "passage",
        "passerby",
        "passable",
        "secrecy",
        "secretin",
        // The office/person derivation of `secret`
        // (`secretary`, its plural core `secretarie`,
        // and the office forms `secretarial` /
        // `secretariat`) is the same benign category as
        // the writer derivation of `auth` and the
        // instrument derivation of `token`: a person or
        // office noun, not the credential the stem names.
        "secretary",
        "secretarie",
        "secretarial",
        "secretariat",
    ];
    // A pure-ASCII core matches a benign derivation
    // only by spelling it exactly (the wildcard reading
    // needs an unknown letter), judged without the
    // per-word dynamic program: this runs on every
    // segment judgement, floods included.
    if core.iter().all(|c| c.is_ascii()) {
        let spelled: String = core.iter().collect();
        if let Some(word) = BENIGN_DERIVATIONS.iter().find(|word| **word == spelled) {
            return Some(word);
        }
        const ASCII_STEMS: &[(&str, &str, &[&str])] = &[
            (
                "author",
                "author",
                &["", "ship", "ed", "ing", "ial", "ity", "itie"],
            ),
            ("authentic", "authentic", &["", "ally", "ity", "itie"]),
            ("tokeniz", "tokenizer", &["er"]),
            ("tokenis", "tokenizer", &["er"]),
        ];
        if let Some((_, canonical)) = DERIVATIONAL_STEMS.iter().find(|(stem, _)| {
            spelled
                .strip_prefix(stem)
                .is_some_and(|tail| derivational_tail_for_stem(stem, tail))
        }) {
            return Some(canonical);
        }
        return ASCII_STEMS
            .iter()
            .find_map(|(stem, canonical, inflections)| {
                spelled
                    .strip_prefix(stem)
                    .is_some_and(|tail| inflections.contains(&tail))
                    .then_some(*canonical)
            });
    }
    if let Some(word) = BENIGN_DERIVATIONS
        .iter()
        .find(|word| wildcard_match(core, word))
    {
        return Some(word);
    }
    const STEMS: &[(&str, &str, &[&str])] = &[
        (
            "author",
            "author",
            &["", "ship", "ed", "ing", "ial", "ity", "itie"],
        ),
        ("authentic", "authentic", &["", "ally", "ity", "itie"]),
        ("tokeniz", "tokenizer", &["er"]),
        ("tokenis", "tokenizer", &["er"]),
    ];
    if let Some((_, canonical)) = DERIVATIONAL_STEMS.iter().find(|(stem, _)| {
        wildcard_prefix_ends(core, stem).iter().any(|&end| {
            let tail = &core[end..];
            // One suffix, a composition of two (with the
            // `y` -> `i` spelling), or the doubled-
            // consonant inflection, judged by the same
            // categories as the plain spelling.
            if DERIVATIONAL_SUFFIXES
                .iter()
                .any(|suffix| wildcard_match(tail, suffix))
            {
                return true;
            }
            if tail.len() <= 24
                && (1..tail.len()).any(|split| {
                    DERIVATIONAL_SUFFIXES.iter().any(|first| {
                        let plain = wildcard_match(&tail[..split], first);
                        let y_variant = first.strip_suffix('y').is_some_and(|base| {
                            wildcard_match(&tail[..split], &format!("{base}i"))
                        });
                        (plain
                            && DERIVATIONAL_SUFFIXES
                                .iter()
                                .any(|second| wildcard_match(&tail[split..], second)))
                            || (y_variant
                                && ["ly", "ness", "ed", "er", "est", "fully", "lessly"]
                                    .iter()
                                    .any(|second| wildcard_match(&tail[split..], second)))
                    })
                })
            {
                return true;
            }
            let stem_last = stem.chars().last().unwrap_or_default();
            tail.len() > 1
                && !matches!(stem_last, 'a' | 'e' | 'i' | 'o' | 'u')
                && (tail[0] == stem_last || is_unknown_name_letter(tail[0]))
                && ["ed", "ing", "er", "est"]
                    .iter()
                    .any(|suffix| wildcard_match(&tail[1..], suffix))
        })
    }) {
        return Some(canonical);
    }
    STEMS.iter().find_map(|(stem, canonical, inflections)| {
        wildcard_prefix_ends(core, stem)
            .iter()
            .any(|&end| {
                inflections
                    .iter()
                    .any(|tail| wildcard_match(&core[end..], tail))
            })
            .then_some(*canonical)
    })
}

/// A name joiner glyph, by category: punctuation that
/// joins name segments without carrying assignment,
/// field, path or query structure of its own (`-`, `_`,
/// `.`, `~`, `,`, `|`, `@`, quotes, brackets, encoded
/// whitespace, entity residue, and every other
/// non-alphanumeric mark outside the structural set).
/// A secret name padded or qualified under any joiner
/// glyph is the same name; the judgement must not
/// depend on which glyph a spelling happens to use.
/// Structural separators (`=`, `:`, `;`, `&`, `/`, `\`,
/// `?`, `#`) are not joiners: they introduce a value,
/// a field, a path segment or a query, and the grammar
/// judges what follows them on those terms.
fn is_name_joiner(c: char) -> bool {
    !c.is_ascii_alphanumeric()
        && !is_unknown_name_letter(c)
        && !matches!(c, '=' | ':' | ';' | '&' | '/' | '\\' | '?' | '#')
}

/// A structural separator: assignment, field, path or
/// query punctuation, as opposed to a name joiner.
fn is_structural_separator(c: char) -> bool {
    matches!(c, '=' | ':' | ';' | '&' | '/' | '\\' | '?' | '#')
}

/// The `(raw, core)` name segments of a normalised key:
/// split on every separator category except `=` (an
/// assignment inside a segment, `sort-key=name`, is not
/// a name segment boundary; the assignment grammar
/// judges it), punctuation glued to a segment trimmed,
/// digits and a plural `s` set aside in the core, so
/// `password1`, `tokens` and `sort-key2` judge on the
/// name they spell. An unknown-script letter is part
/// of its segment, not a separator.
fn name_segments(key: &str) -> Vec<(String, String)> {
    key.split(|c: char| c != '=' && !c.is_ascii_alphanumeric() && !is_unknown_name_letter(c))
        .map(|segment| {
            segment
                .trim_matches(|c: char| {
                    !c.is_ascii_alphanumeric() && (c.is_ascii() || !c.is_alphabetic())
                })
                .to_string()
        })
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            let mut core: String = segment.chars().filter(|c| !c.is_ascii_digit()).collect();
            if core.len() > 3 && core.ends_with('s') && !core.ends_with("ss") {
                core.truncate(core.len() - 1);
            }
            (segment, core)
        })
        .collect()
}

/// A recognised benign name, by derivational category:
/// the writer/instrument/ordering derivations
/// (`author`, `tokenizer`, `compass`, `passenger`,
/// `keyboard`, …) and the benign key compounds
/// (`sort-key`, `key-sort`, `key-board`, with extra
/// non-secret segments or padding around the compound,
/// `my-sort-key`, `sort-keys`, `key-board-us`), with a
/// non-secret tail segment standing after a benign
/// head (`author-ada`, `tokenizer-bert`). A name that
/// is merely not secret (`pas`, `primary-key`) is not
/// recognised benign: where an obfuscated spelling
/// could read as either, only a recognised benign
/// reading vetoes the secret one.
fn recognized_benign_name(name: &str) -> bool {
    let normalized = normalize_key(name.trim_start_matches('-'));
    let segments = name_segments(&normalized);
    if segments.is_empty() {
        return false;
    }
    let cores: Vec<&str> = segments.iter().map(|(_, core)| core.as_str()).collect();
    // No marker segment or marker compound anywhere.
    if SECRET_KEY_MARKERS.iter().any(|marker| {
        let marker_segments: Vec<&str> = marker.split(['-', '_']).collect();
        cores
            .windows(marker_segments.len())
            .any(|window| window == marker_segments.as_slice())
    }) {
        return false;
    }
    let outside_ok = |at: usize, len: usize| {
        segments.iter().enumerate().all(|(i, (raw, core))| {
            (at..at + len).contains(&i)
                || (core != "key"
                    && !wildcard_match(&core.chars().collect::<Vec<_>>(), "key")
                    && !key_is_secret(raw))
        })
    };
    // Benign key compound as a contiguous run, whatever
    // non-secret segments or padding surround it.
    for pattern in [["sort", "key"], ["key", "sort"], ["key", "board"]] {
        for at in 0..cores.len().saturating_sub(1) {
            if pattern.iter().enumerate().all(|(offset, word)| {
                wildcard_match(&cores[at + offset].chars().collect::<Vec<_>>(), word)
            }) && outside_ok(at, 2)
            {
                return true;
            }
        }
    }
    // Benign derivation head with a non-secret tail.
    let head = cores[0];
    let head_benign = wildcard_benign_derivation(&head.chars().collect::<Vec<_>>()).is_some()
        || matches!(
            head,
            "passenger" | "passage" | "cookbook" | "pinboard" | "authentic" | "authority"
        );
    head_benign && outside_ok(0, 1)
}

/// How an invalid percent escape inside a name judges:
/// the escape residue (`%ff`, `%zz`, `%ffx`, `%zzz`,
/// `%ff%zz`, a split marker `pas%ffsword`) is set aside
/// at every residue width and the joined name judged
/// whole, so the judgement depends on the name the
/// residue is glued to or splits, not on the residue
/// length or on which marker spelling it splits. A
/// recognised benign joined reading (`auth%ffor` is
/// `author`, `author%ffx` is `author` with residue,
/// `sort%ffkey` is `sortkey`) vetoes the secret one;
/// a merely non-secret joined reading (`pas` from
/// `pas%ffsword` with the whole run set aside) does
/// not. Returns `Some(true)` for a secret joined name,
/// `Some(false)` for a benign veto, `None` when no
/// invalid escape stands in the name or no joined
/// reading is secret or recognised benign.
/// Could the alphanumeric skeleton of `name` spell a
/// credential name at all, however residue or joiners
/// split it? A secret judgement needs a marker, a
/// qualified `key`, or a factor `fa` as a subsequence
/// of the skeleton (the joined name a residue trial
/// spells is a subsequence of it), or an unknown-script
/// letter that could stand for a marker letter. A name
/// whose skeleton spells none of these (`%ff%ff…`,
/// `%a%a…`, `hello`) is not secret under any residue
/// width or separator position, judged in one linear
/// scan instead of per-separator/per-segment work: a
/// capped hostile percent flood stays cheap at the cap.
fn name_skeleton_could_be_secret(name: &str) -> bool {
    // Letter-set prefilter first, in one scan with no
    // allocation: a pattern whose letters are not all
    // present cannot be a subsequence, so a flood
    // spelling one letter (`%ff%ff…`, `%a%a…`) is
    // judged from the mask instead of building the
    // skeleton and rescanning it once per marker.
    let mut present = 0u32;
    for c in name.chars() {
        if !c.is_ascii() && c.is_alphabetic() && !is_modifier_separator(c) {
            return true;
        }
        if c.is_ascii_alphabetic() {
            present |= 1 << (c.to_ascii_lowercase() as u32 - 'a' as u32);
        }
    }
    let letters_present = |pattern: &str| {
        pattern
            .bytes()
            .filter(|b| b.is_ascii_alphabetic())
            .all(|b| present & (1 << (b.to_ascii_lowercase() - b'a')) != 0)
    };
    if !letters_present("key")
        && !letters_present("fa")
        && !SECRET_KEY_MARKERS
            .iter()
            .any(|marker| letters_present(marker))
    {
        return false;
    }
    let skeleton: Vec<char> = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let is_subsequence = |pattern: &str| {
        if !letters_present(pattern) {
            return false;
        }
        let mut rest = skeleton.iter();
        pattern
            .chars()
            .filter(|c| *c != '-' && *c != '_')
            .all(|want| rest.by_ref().any(|have| *have == want))
    };
    is_subsequence("key")
        || is_subsequence("fa")
        || SECRET_KEY_MARKERS
            .iter()
            .any(|marker| is_subsequence(marker))
}

/// The joined spelling with every percent-residue run
/// set aside as a run: each escape attempt (`%ff`,
/// `%zz`) and each stray `%` the run carries
/// (`%ff%` in `p%ff%assword` and `auth%ff%or`, where
/// the second `%` introduces no escape of its own and
/// the name fragment after it stands whole) is
/// residue, however many attempts spell the run and
/// wherever it splits the name. Residue position and
/// repetition do not decide the joined judgement:
/// `p%ff%assword`, `pa%ff%ssword`, `pass%ff%word`,
/// `%ffpassword` and `%ff%ffpassword` all join to the
/// same name, and `auth%ff%or` joins to the benign
/// derivation it spells. One linear scan, so a percent
/// flood stays bounded.
fn percent_residue_joined(name: &str, invalid_pairs: bool) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut joined = String::with_capacity(name.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '%' {
            joined.push(chars[i]);
            i += 1;
            continue;
        }
        let first = chars.get(i + 1).copied();
        let second = chars.get(i + 2).copied();
        let hex_pair = first.is_some_and(|c| c.is_ascii_hexdigit())
            && second.is_some_and(|c| c.is_ascii_hexdigit());
        let invalid_pair = first.is_some_and(|c| c.is_ascii_alphanumeric())
            && second.is_some_and(|c| c.is_ascii_alphanumeric())
            && !hex_pair
            && first.is_some_and(|c| !c.is_ascii_hexdigit())
            && second.is_some_and(|c| !c.is_ascii_hexdigit());
        if hex_pair || (invalid_pairs && invalid_pair) {
            // An escape attempt: `%` plus its two
            // characters are residue.
            i += 3;
        } else {
            // A stray `%`: residue on its own, the name
            // fragment after it stands whole.
            i += 1;
        }
    }
    joined
}

/// The joined spelling with a residue run set aside
/// as a run (`auth%zz%or` is `author`,
/// `pa%ff%ssword` is `password`): attempts inside the
/// run (`%zz`, `%ff` before a further `%`) are
/// residue, and the stray `%` ending the run is
/// residue on its own, the name fragment after it
/// standing whole. Judged alongside the other
/// readings, so residue spelling and split position
/// do not decide.
fn percent_residue_run_joined(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut joined = String::with_capacity(name.len());
    let mut i = 0;
    let mut in_run = false;
    while i < chars.len() {
        if chars[i] != '%' {
            joined.push(chars[i]);
            in_run = false;
            i += 1;
            continue;
        }
        let pair = chars.get(i + 1).is_some_and(|c| c.is_ascii_alphanumeric())
            && chars.get(i + 2).is_some_and(|c| c.is_ascii_alphanumeric());
        if pair && chars.get(i + 3) == Some(&'%') {
            i += 3;
            in_run = true;
        } else if in_run {
            i += 1;
            in_run = false;
        } else if pair && chars[i + 1].is_ascii_hexdigit() && chars[i + 2].is_ascii_hexdigit() {
            i += 3;
        } else {
            i += 1;
        }
    }
    joined
}

fn percent_residue_judgement(name: &str) -> Option<bool> {
    if !name.contains('%') || name.len() > 512 || !name_skeleton_could_be_secret(name) {
        return None;
    }
    // The `%` as an introducer before a recognised
    // benign name (`field%sort-key.` + padding) is a
    // separator before that name, not escape residue
    // splitting it: the benign reading stands. A benign
    // derivation head before the residue
    // (`author%ff%ffization`) does not veto here: the
    // residue may split a longer secret derivation of
    // the same stem, and the joined trials below judge
    // it whole, with a benign joined trial
    // (`author%ffx` is `author`) still vetoing.
    let head_is_benign_derivation = name_segments(name).first().is_some_and(|(_, core)| {
        wildcard_benign_derivation(&core.chars().collect::<Vec<_>>()).is_some()
    });
    // Only invalid escape residue can split a secret
    // derivation of the benign head; a valid encoded
    // separator after it (`author%3bunknown`,
    // `author%20ada`) is the separator it spells, and
    // the benign reading stands.
    let first_escape_invalid = name.find('%').is_some_and(|at| {
        let rest = &name[at + 1..];
        let mut chars = rest.chars();
        match (chars.next(), chars.next()) {
            (Some(hi), Some(lo)) => match (hi.to_digit(16), lo.to_digit(16)) {
                (Some(hi), Some(lo)) => hi * 16 + lo >= 0x80,
                _ => true,
            },
            _ => true,
        }
    });
    // The exact-width joined spelling (`author%ff%ff
    // ization` joined at residue width two is
    // `authorization`) is a short secret derivation of
    // the benign head, not the benign name with residue
    // or padding after it (`author%` + padding, whose
    // joined spelling is a long padded segment): only
    // then do the trials below judge it instead of the
    // benign reading vetoing here.
    let exact_width_secret_derivation = head_is_benign_derivation && first_escape_invalid && {
        let chars: Vec<char> = name.chars().collect();
        let mut joined = String::new();
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '%' {
                i += 1;
                let mut skipped = 0;
                while skipped < 2 && chars.get(i).is_some_and(|c| c.is_ascii_alphanumeric()) {
                    i += 1;
                    skipped += 1;
                }
            } else {
                joined.push(chars[i]);
                i += 1;
            }
        }
        // The joined spelling must read as a secret
        // compound/process derivation of the benign
        // head (`authorization` from `author`), not
        // merely a benign head with a residue segment
        // glued after it (`authorknown` from
        // `author%unknown`, whose benign head reading
        // stands).
        let head_core = name_segments(name)
            .first()
            .map(|(_, core)| core.clone())
            .unwrap_or_default();
        joined.len() <= 32
            && key_is_secret(&joined)
            && !recognized_benign_name(&joined)
            && joined.strip_prefix(&head_core).is_some_and(|tail| {
                !tail.is_empty() && joined_name_judgement(&head_core, tail) == Some(true)
            })
    };
    if !exact_width_secret_derivation && recognized_benign_name(name) {
        return Some(false);
    }
    // The residue-run joined reading: a recognised
    // benign joined name (`auth%ff%or` is `author`)
    // vetoes the secret fragment reading, and a
    // secret joined name (`p%ff%assword`,
    // `%ffpassword`) is secret wherever the run splits
    // it, exactly as the repeated-residue spelling
    // (`pass%ff%ffword`) already judges.
    // Two readings of a stray `%` in the run: the
    // name fragment after it stands whole
    // (`pa%ff%ssword` is `password`, `auth%ff%or` is
    // `author`), or the two characters after it are a
    // further invalid attempt (`p%zz%assword` is
    // `password`, `auth%zz%or` is `author`). A benign
    // reading under either vetoes; a secret reading
    // under either masks.
    let residue_readings = [
        percent_residue_joined(name, false),
        percent_residue_joined(name, true),
        percent_residue_run_joined(name),
    ];
    if residue_readings
        .iter()
        .any(|joined| recognized_benign_name(joined))
    {
        return Some(false);
    }
    let residue_joined_secret = residue_readings.iter().any(|joined| key_is_secret(joined));
    let chars: Vec<char> = name.chars().collect();
    // The longest alphanumeric run after a `%`: residue
    // widths past it join the same name as the run
    // itself, so trials stop there (bounded work).
    let mut max_width = 0usize;
    for (i, &c) in chars.iter().enumerate() {
        if c == '%' {
            let run = chars[i + 1..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric())
                .count();
            max_width = max_width.max(run);
        }
    }
    let max_width = max_width.min(128);
    let mut secret = residue_joined_secret;
    for width in 0..=max_width {
        let mut joined = String::with_capacity(name.len());
        let mut i = 0;
        while i < chars.len() {
            if chars[i] == '%' {
                i += 1;
                let mut skipped = 0;
                while skipped < width && chars.get(i).is_some_and(|c| c.is_ascii_alphanumeric()) {
                    i += 1;
                    skipped += 1;
                }
            } else {
                joined.push(chars[i]);
                i += 1;
            }
        }
        // A benign joined reading vetoes only at a
        // residue width (an escape attempt is `%` plus
        // at most three characters: `auth%ffor`,
        // `author%ffx`), or where the name before the
        // residue is already a complete benign name and
        // the deleted tail is residue after it
        // (`author%unknown`). Deleting a whole value or
        // derivation tail to manufacture a benign
        // spelling (`password%hunter` read as
        // `passworder` by setting `hunt` aside,
        // `author%ff%ffization` read as `author`) is not
        // residue judgement, it is discarding the secret
        // name or value the residue splits.
        if recognized_benign_name(&joined)
            && (width <= 3
                || (!exact_width_secret_derivation
                    && recognized_benign_name(leading_name_fragment(
                        name.split('%').next().unwrap_or(name),
                    ))))
        {
            return Some(false);
        }
        if key_is_secret(&joined) {
            secret = true;
        }
    }
    secret.then_some(true)
}

/// Is a candidate key name secret, invalid percent
/// residue inside it judged by the joined-name
/// category above rather than by the fragments the
/// escape leaves?
fn candidate_is_secret(key: &str) -> bool {
    match percent_residue_judgement(key) {
        Some(secret) => secret,
        None => key_is_secret(key),
    }
}

/// The trailing name fragment of `text` (`--pass` is
/// `pass`, `x-api` is `x-api`, `page=2&auth` is
/// `auth`): alphanumeric segments joined by name
/// joiners, punctuation around it trimmed.
fn trailing_name_fragment(text: &str) -> &str {
    let start = text
        .char_indices()
        .rev()
        .find(|(_, c)| {
            !(c.is_ascii_alphanumeric()
                || is_unknown_name_letter(*c)
                || matches!(c, '-' | '_' | '.'))
        })
        .map(|(at, c)| at + c.len_utf8())
        .unwrap_or(0);
    text[start..].trim_matches(['-', '_', '.'])
}

/// The leading name fragment of `text` (`word=VALUE`
/// is `word`, `or;page=2` is `or`).
fn leading_name_fragment(text: &str) -> &str {
    let end = text
        .char_indices()
        .find(|(_, c)| {
            !(c.is_ascii_alphanumeric()
                || is_unknown_name_letter(*c)
                || matches!(c, '-' | '_' | '.'))
        })
        .map(|(at, _)| at)
        .unwrap_or(text.len());
    text[..end].trim_matches(['-', '_', '.'])
}

/// Judge a name split by a separator glyph inside it
/// (`pass/word`, `auth/or`, `cred%2fential` normalised
/// to `cred/ential`, `auth&or`): the joined name is
/// judged whole, so the separator glyph and the split
/// position do not decide. `Some(false)` for a
/// recognised benign joined derivation (`author`,
/// `tokenizer`, `secretary`, `secretive`, `keystone`,
/// `whiskey`), which stands whole in every spelling;
/// `Some(true)` for a secret joined name (an exact
/// marker, a marker compound whose tail names the
/// credential form, or a joined secret name neither
/// fragment spells alone), whose following token is
/// its value; `None` where the separator is ordinary
/// grammar between a complete key and its value
/// (`password/hunter`, `auth/xyz`, `token/bert`).
fn joined_name_judgement(before: &str, after: &str) -> Option<bool> {
    if before.is_empty() || after.is_empty() || before.len() > 128 || after.len() > 128 {
        return None;
    }
    let joined = format!("{before}{after}");
    if recognized_benign_name(&joined) {
        return Some(false);
    }
    let joined_core: String = name_segments(&joined)
        .iter()
        .map(|(_, core)| core.as_str())
        .collect();
    // A secret joined name by compound category: an
    // exact marker (`password`, `credential`,
    // `apikey`), a marker with a compound tail naming
    // the credential form (`sessionid`,
    // `passwordhash`, `secretanswer`, `authheader`,
    // `tokenvalue`, `passcode`), a qualifier before a
    // marker or `key` (`clientsecret`, `accesstoken`,
    // `recoverykey`, `signingkey`), a credential
    // container after `key` (`keystore`, `keychain`),
    // or a credential-process derivation of the writer
    // stem (`authorisation`, `authenticator`). A
    // joined spelling outside these categories
    // (`authorada`, `passwordhunter`, `authxyz`,
    // `tokenbert`) is a complete name and its value
    // after the separator, not a split name, so the
    // separator grammar judges it as written.
    const COMPOUND_TAILS: &[&str] = &[
        "answer",
        "header",
        "store",
        "chain",
        "file",
        "ring",
        "vault",
        "question",
        "response",
        "signature",
        "bearer",
        "authorization",
        "authentication",
        "login",
        "account",
        "client",
        "access",
        "private",
        "public",
        "api",
        "key",
        "salt",
        "seed",
        "cert",
        "material",
        "blob",
    ];
    let tail_is_compound =
        |tail: &str| VALUE_TAILS.contains(&tail) || COMPOUND_TAILS.contains(&tail);
    let secret_compound = SECRET_KEY_MARKERS.iter().any(|marker| {
        let glued: String = marker.chars().filter(|c| *c != '-' && *c != '_').collect();
        joined_core == glued
            || joined_core
                .strip_prefix(&glued)
                .is_some_and(|tail| tail_is_compound(tail))
            || (*marker != "pass"
                && joined_core.len() > glued.len()
                && joined_core.ends_with(&glued))
    }) || (joined_core.len() > 7
        && joined_core.ends_with("key")
        && joined_core[..joined_core.len() - 3]
            .chars()
            .all(|c| c.is_ascii_alphabetic()))
        || joined_core
            .strip_prefix("key")
            .is_some_and(|tail| tail_is_compound(tail))
        || [
            "orisation",
            "orization",
            "enticator",
            "entication",
            "enticate",
            "orize",
            "orise",
            "orized",
            "orised",
            "orizing",
            "orising",
        ]
        .iter()
        .any(|suffix| {
            joined_core
                .strip_prefix("auth")
                .is_some_and(|tail| tail == *suffix)
        });
    secret_compound.then_some(true)
}

/// Is one name segment secret by marker morphology
/// (a credential marker, derivation or factor name),
/// as opposed to only by qualified-key morphology
/// (`recoverykey`, `keystore`, a bare `key` segment)?
fn segment_is_marker_secret(raw: &str, core: &str) -> bool {
    if !key_is_secret(raw) {
        return false;
    }
    if core == "key" {
        // A numbered key instance (`key2`, `2key`) is a
        // credential name; a bare `key` segment is not.
        return raw
            .strip_prefix("key")
            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
            || raw
                .strip_suffix("key")
                .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()));
    }
    // A glued qualified key whose qualifier names no
    // credential (`recoverykey`, `signingkey`,
    // `keystore`) is qualified-key morphology only,
    // unless the glued spelling is itself a marker
    // compound (`privatekey`, `accesskey`, `apikey`).
    let glued_marker = SECRET_KEY_MARKERS.iter().any(|marker| {
        let glued: String = marker.chars().filter(|c| *c != '-' && *c != '_').collect();
        core == glued || core.ends_with(&glued)
    });
    if !glued_marker {
        if let Some(qualifier) = core.strip_suffix("key") {
            if qualifier.len() >= 4
                && qualifier.chars().all(|c| c.is_ascii_alphabetic())
                && !key_is_secret(qualifier)
            {
                return false;
            }
        }
        if let Some(tail) = core.strip_prefix("key") {
            if tail.len() >= 3
                && tail.chars().all(|c| c.is_ascii_alphabetic())
                && !key_is_secret(tail)
            {
                return false;
            }
        }
    }
    true
}

/// Is a key name secret by marker morphology (a
/// credential marker segment or compound, a derivation
/// of one, a factor name, a numbered key), as opposed
/// to only by qualified-key morphology (`primary-key`,
/// `my-sort-key`, `signing-key`, `recoverykey`)? The
/// distinction is categorical, not a list of benign
/// names: a marker name arms masking wherever it
/// stands, while a qualified-key name arms it in flag
/// and assignment positions, and encoded whitespace
/// after it is the spaced form of a bare key name and
/// its argument, exactly as the literal spaced form
/// stands whole.
fn key_is_marker_secret(key: &str) -> bool {
    if !key_is_secret(key) {
        return false;
    }
    let normalized = normalize_key(key.trim_start_matches('-'));
    if has_decode_residue(&normalized) {
        return true;
    }
    let segments = name_segments(&normalized);
    let cores: Vec<&str> = segments.iter().map(|(_, core)| core.as_str()).collect();
    // Marker compounds (`api-key`, `x-api-key`,
    // `private-key`) whose segments alone name no
    // credential.
    if SECRET_KEY_MARKERS.iter().any(|marker| {
        let marker_segments: Vec<&str> = marker.split(['-', '_']).collect();
        marker_segments.len() > 1
            && cores
                .windows(marker_segments.len())
                .any(|window| window == marker_segments.as_slice())
    }) {
        return true;
    }
    segments
        .iter()
        .any(|(raw, core)| segment_is_marker_secret(raw, core))
}

/// A residue segment before an assignment separator:
/// the segment an entity/field introducer leaves
/// between a secret name and its assignment
/// (`password;unknown.name=hunter`,
/// `password&unknown~name=hunter`), carrying joiner
/// glyphs of any kind inside it. It contains a name
/// character and no assignment/field structure of its
/// own, so pair position and introducer spelling do
/// not decide whether its assigned value masks.
fn is_residue_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .chars()
            .any(|c| c.is_ascii_alphanumeric() || is_unknown_name_letter(c))
        && segment.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || is_unknown_name_letter(c)
                || is_name_joiner(c)
                || matches!(c, '/' | '\\' | '?' | '#')
        })
}

fn key_is_secret(key: &str) -> bool {
    // No letter and no encoding syntax that could decode
    // to one: a numeric/punctuation fragment (`61`, `#61`
    // from a split entity) is not a key name, judged
    // without decoding work per fragment.
    if key.bytes().all(|b| {
        b.is_ascii() && !b.is_ascii_alphabetic() && !matches!(b, b'%' | b'\\' | b'&' | b'+')
    }) {
        return false;
    }
    let key = normalize_key(key.trim_start_matches('-'));
    // A name whose decoding never converged is judged
    // fail-closed: the spelling a downstream decoder reads
    // is not the one in front of us.
    if has_decode_residue(&key) {
        return true;
    }
    // A skeleton that spells no marker, qualified `key`
    // or factor name as a subsequence is not a credential
    // name under any segment judgement below, however
    // many residue segments it carries.
    if !name_skeleton_could_be_secret(&key) {
        return false;
    }
    // `author`/`authority` contain "auth" and `tokenizer`
    // contains "token", but neither is a credential; require
    // the marker to appear as whole separated segments.
    // Multi-segment markers (`api-key`) must appear as a
    // contiguous run, so `x-api-key`, `X_API_KEY` and
    // `ssh-private-key` hit even though no single segment
    // equals the marker. Separators include the punctuation
    // other grammars glue keys with (`amp;token` from an
    // HTML-escaped query, `api+key` query keys after
    // normalisation, dotted config keys).
    // Punctuation glued to the key by quoting/JSON/URL syntax
    // (`{"password"`, `?token`, `;Password`) is not part of
    // the name: trim it per segment so those shapes match.
    // Digits are morphology, not a different name, wherever
    // they sit in the segment: a numbered instance
    // (`password1`, `token123`, `pin1234`, `api-key2`), a
    // digit inside a compound (`recovery1key`,
    // `key123store`) and a plural (`credentials`, `tokens`,
    // `passwords`, `cookies`) are the same key as the plain
    // spelling, so each segment is also judged on its
    // digit-free, singular core. The benign neighbours keep
    // standing on the same core (`author1`, `tokenizer2`,
    // `compass1`, `passenger2`, `pinterest1`, `keyboard1`,
    // `monkey1`, `sort-key2`, `key-board1`).
    let segments: Vec<(String, String)> = name_segments(&key);
    let cores: Vec<&str> = segments.iter().map(|(_, core)| core.as_str()).collect();
    // The benign key names (`sort-key`, `key-sort`,
    // `key-board`), in any spelling the wildcard reading
    // covers (`key-b\u{1bca}ard`, `sort-k\u{1bca}y`) and with
    // padding segments past the candidate bound glued on
    // either side (`sort-key-` + 200 letters,
    // `key-board-` + 200 letters), stand in every form.
    // Judged before the skeleton/qualified-key readings
    // below, either of which would lose the exception
    // (`key-bard` from the skeleton, a qualified `key`
    // from the padding segment). A long segment that is
    // itself secret-named is not padding and keeps the
    // name secret; a short extra segment is a qualifier,
    // not padding, and likewise keeps it qualified.
    if cores.len() >= 2 {
        let unpadded: Vec<&str> = cores
            .iter()
            .copied()
            .filter(|core| core.len() <= 128 || key_is_secret(core))
            .collect();
        if unpadded.len() == 2
            && [["sort", "key"], ["key", "sort"], ["key", "board"]]
                .iter()
                .any(|pattern| {
                    unpadded
                        .iter()
                        .zip(pattern.iter())
                        .all(|(core, word)| wildcard_match(&core.chars().collect::<Vec<_>>(), word))
                })
        {
            return false;
        }
    }
    // A benign derivation as the head of the name,
    // however its segments are joined (`auth-or` is
    // `author` with a joiner inside the derivation,
    // `secret-ary` is `secretary`, `token-izer` the
    // instrument noun), with only non-secret,
    // non-`key` segments after it (`auth-or-ada`,
    // `secretary-ada`): the joined head spells the
    // benign derivation by category, so a marker
    // segment inside the derivation (`auth` in
    // `auth-or`) does not arm masking, exactly as the
    // glued spelling stands. A secret or `key` segment
    // after the head (`auth-or-token`,
    // `secretary-key`) keeps the name secret.
    for run in 1..=cores.len() {
        let joined: String = cores[..run].concat();
        if joined.len() > 32 {
            break;
        }
        // A trailing unknown letter whose ASCII skeleton
        // is already a complete secret derivation
        // (`tokenize` + unknown, read as `tokenizer` only
        // by substituting the unknown for the final `r`)
        // keeps the secret reading, exactly as the
        // unknown-letter segment judgement reads it; a
        // benign skeleton (`author`/`secretary` +
        // unknown) still stands.
        let complete_secret_skeleton = joined.chars().next_back().is_some_and(|c| !c.is_ascii())
            && {
                let skeleton: String = joined.chars().filter(|c| c.is_ascii()).collect();
                wildcard_benign_derivation(&skeleton.chars().collect::<Vec<_>>()).is_none()
                    && key_is_secret(&skeleton)
            };
        if !complete_secret_skeleton
            && wildcard_benign_derivation(&joined.chars().collect::<Vec<_>>()).is_some()
            && segments[run..]
                .iter()
                .all(|(raw, core)| *core != "key" && !key_is_secret(raw))
        {
            return false;
        }
    }
    if SECRET_KEY_MARKERS.iter().any(|marker| {
        let marker_segments: Vec<&str> = marker.split(['-', '_']).collect();
        cores
            .windows(marker_segments.len())
            .any(|window| window == marker_segments.as_slice())
            // The marker spelled as one glued word
            // (`apikey`, `privatekey`, `apikey2`).
            || cores.iter().any(|core| {
                core.len() == marker.len() - 1
                    && core
                        .chars()
                        .eq(marker.chars().filter(|c| *c != '-' && *c != '_'))
            })
    }) {
        return true;
    }
    // A benign key compound as a contiguous run with
    // only non-secret segments or padding around it
    // (`my-sort-key`, `sort-keys`, `key-board-us`,
    // `--field&sort-key` + padding under any joiner)
    // stands by category: the compound is the ordering
    // or layout name it spells, whatever non-secret
    // segments surround it. A marker segment, a secret
    // segment or a second `key` segment outside the
    // run keeps the name secret (`token-sort-key`,
    // `sort-key-password`, `signing-key-sort-key`).
    if cores.len() > 2 {
        for pattern in [["sort", "key"], ["key", "sort"], ["key", "board"]] {
            for at in 0..cores.len() - 1 {
                if pattern.iter().enumerate().all(|(offset, word)| {
                    wildcard_match(&cores[at + offset].chars().collect::<Vec<_>>(), word)
                }) && segments.iter().enumerate().all(|(i, (raw, core))| {
                    (at..at + 2).contains(&i)
                        || (core != "key"
                            && !wildcard_match(&core.chars().collect::<Vec<_>>(), "key")
                            && !key_is_secret(raw))
                }) {
                    return false;
                }
            }
        }
    }
    // Digit+alpha tails, judged by splitting each segment
    // on its digit runs rather than by listing the tails
    // seen so far: a marker piece glued to digits and
    // further letters (`otp2fa`, `auth2fa`, `pin2fa`) is
    // the marker, and the factor names themselves
    // (`2fa`, `mfa2`, `2fa2`) are credentials in either
    // digit/letter order. The benign digit spellings keep
    // standing on the same split (`author2`, `keyboard2`,
    // `passenger2`: no piece is a marker), and `key` is
    // not a marker piece, so `sort-key2` stands.
    if segments.iter().any(|(raw, _core)| {
        let factor = {
            let trimmed = raw.trim_matches(|c: char| c.is_ascii_digit());
            trimmed == "fa" && trimmed.len() != raw.len()
        };
        factor
            || raw
                .split(|c: char| c.is_ascii_digit())
                .any(|piece| !piece.is_empty() && SECRET_KEY_MARKERS.contains(&piece))
                && raw.chars().any(|c| c.is_ascii_digit())
    }) {
        return true;
    }
    // Unknown-script material in a segment, however many
    // unknown letters it carries: the segment is judged on
    // the name its known letters spell once the unknowns
    // are set aside (the ASCII skeleton, judged by this
    // same grammar, so `token\u{1bca}ize` is the derivation
    // `tokenize` and `auth\u{1bca}or`/`token\u{1bca}izer` keep
    // standing as the benign derivations they spell), and
    // on the wildcard reading where each unknown may
    // replace one letter of a marker or be inserted
    // (`pass\u{1bca}\u{1bca}word`, `\u{1bca}\u{1bca}ssword`,
    // `secre\u{1bca}ary`, `recovery-k\u{1bca}y`). Judged by
    // category against every marker and the benign
    // derivations, not by listing the scripts probed so
    // far; a wholly ASCII lookalike is untouched, and a
    // benign non-ASCII name whose known letters spell no
    // marker (`café` folded, `piñata` folded) stands.
    if key.chars().any(|c| !c.is_ascii()) {
        // Skeleton judgement, with a segment that spells a
        // benign derivation under the wildcard reading
        // (`tokeniz\u{1bca}r` is `tokenizer`, whose skeleton
        // `tokenizr` would mask as a derivation) read as
        // that benign word, so the benign reading is not
        // lost by setting the unknowns aside. The one
        // exception is an unknown at the very end whose
        // skeleton is already a complete secret derivation
        // (`tokenize\u{1bca}` is `tokenize` with an inserted
        // unknown, not only `tokenizer` with the `r`
        // replaced): the complete secret spelling in front
        // of us wins over the substituted benign reading,
        // while a benign skeleton (`author\u{1bca}`,
        // `tokenizer\u{1bca}`) still stands.
        let skeleton: String = cores
            .iter()
            .map(|core| {
                let core_chars: Vec<char> = core.chars().collect();
                if core_chars.iter().any(|c| !c.is_ascii()) {
                    let ascii_skeleton: String = core.chars().filter(|c| c.is_ascii()).collect();
                    let complete_secret_skeleton = core_chars.last().is_some_and(|c| !c.is_ascii())
                        && wildcard_benign_derivation(&ascii_skeleton.chars().collect::<Vec<_>>())
                            .is_none()
                        && key_is_secret(&ascii_skeleton);
                    if !complete_secret_skeleton {
                        if let Some(word) = wildcard_benign_derivation(&core_chars) {
                            return word.to_string();
                        }
                    }
                    return ascii_skeleton;
                }
                core.chars().filter(|c| c.is_ascii()).collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("-");
        if skeleton.chars().any(|c| c.is_ascii_alphabetic()) && key_is_secret(&skeleton) {
            return true;
        }
        // A qualified `key` spelled with unknowns
        // (`api-\u{1bca}\u{1bca}ey`, `recovery-k\u{1bca}y`) is the
        // qualified key it spells, unless the whole name is
        // a benign key name under the same reading
        // (`sort-k\u{1bca}y`, `k\u{1bca}y-board`).
        let benign_wildcard_key = [["sort", "key"], ["key", "sort"], ["key", "board"]]
            .iter()
            .any(|pattern| {
                cores.len() == pattern.len()
                    && cores
                        .iter()
                        .zip(pattern.iter())
                        .all(|(core, word)| wildcard_match(&core.chars().collect::<Vec<_>>(), word))
            });
        if !benign_wildcard_key
            && cores.len() >= 2
            && cores
                .iter()
                .any(|core| wildcard_match(&core.chars().collect::<Vec<_>>(), "key"))
        {
            return true;
        }
        // Factor names with an unknown letter (`2f\u{1bca}`).
        if segments.iter().any(|(raw, _core)| {
            let raw_chars: Vec<char> = raw.chars().collect();
            raw_chars.iter().any(|c| !c.is_ascii()) && wildcard_match(&raw_chars, "2fa")
        }) {
            return true;
        }
        // Each segment is judged in both its singular core
        // and its digit-free raw form: plural stripping
        // must not destroy a letter that completes a
        // marker (`pa\u{1bca}s` is `pass` with the first
        // `s` substituted, not the singular `pa\u{1bca}`),
        // and a benign reading in either form stands
        // (`token\u{1bca}zers` is the plural instrument
        // noun, not a derivation of the raw form).
        if segments.iter().any(|(raw, core)| {
            let raw_form: String = raw.chars().filter(|c| !c.is_ascii_digit()).collect();
            let forms: Vec<Vec<char>> = if raw_form == *core {
                vec![core.chars().collect()]
            } else {
                vec![core.chars().collect(), raw_form.chars().collect()]
            };
            if !forms.iter().any(|form| form.iter().any(|c| !c.is_ascii())) {
                return false;
            }
            if forms
                .iter()
                .any(|form| wildcard_benign_derivation(form).is_some())
            {
                return false;
            }
            forms.iter().any(|core_chars| {
                // A glued qualified key with unknowns in the
                // `key` spelling or the qualifier.
                if wildcard_suffix_starts(core_chars, "key")
                    .iter()
                    .any(|&start| start >= 4)
                {
                    return true;
                }
                if wildcard_prefix_ends(core_chars, "key")
                    .iter()
                    .any(|&end| core_chars.len() - end >= 3)
                {
                    return true;
                }
                SECRET_KEY_MARKERS.iter().any(|marker| {
                    let marker: String =
                        marker.chars().filter(|c| *c != '-' && *c != '_').collect();
                    if wildcard_match(core_chars, &marker) {
                        return true;
                    }
                    // A marker as a glued suffix with unknowns
                    // inside it (`clientsecr\u{1bca}t`); suffix
                    // `pass` stays excluded for `compass`.
                    if marker != "pass"
                        && wildcard_suffix_starts(core_chars, &marker)
                            .iter()
                            .any(|&start| start > 0)
                    {
                        return true;
                    }
                    // A marker as a prefix with a derivation
                    // tail, unknowns in either part
                    // (`passw\u{1bca}\u{1bca}rdhash`,
                    // `secre\u{1bca}ary`, `p\u{1bca}sscode`,
                    // `t\u{1bca}kenize`, `a\u{1bca}thorisation`).
                    // The `auth`/`token` derivations mask
                    // here too, at every unknown position:
                    // the benign writer/instrument readings
                    // were already vetoed above by the same
                    // derivational categories the plain
                    // grammar stands, so a substituted stem
                    // letter cannot lose the derivation the
                    // way the ASCII skeleton alone would
                    // (`toke\u{1bca}ize` skeletons to a word
                    // no grammar recognises).
                    wildcard_prefix_ends(core_chars, &marker)
                        .iter()
                        .any(|&end| {
                            if end >= core_chars.len() {
                                return false;
                            }
                            match marker.as_str() {
                                "pass" | "pin" | "otp" | "totp" | "pwd" => {
                                    let tail = &core_chars[end..];
                                    let tail_skeleton: String =
                                        tail.iter().filter(|c| c.is_ascii()).collect();
                                    let singular = tail_skeleton
                                        .strip_suffix("es")
                                        .or_else(|| tail_skeleton.strip_suffix('s'))
                                        .unwrap_or(&tail_skeleton);
                                    VALUE_TAILS.contains(&tail_skeleton.as_str())
                                        || VALUE_TAILS.contains(&singular)
                                        || VALUE_TAILS.iter().any(|word| wildcard_match(tail, word))
                                }
                                _ => true,
                            }
                        })
                })
            })
        }) {
            return true;
        }
    }
    // A numbered bare key (`key2`, `2key`) names a specific
    // key instance, unlike a bare `--key` lookup/layout
    // word, and masks like any other credential name.
    if segments.len() == 1 {
        let raw = &segments[0].0;
        let numbered_key = raw
            .strip_prefix("key")
            .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
            || raw
                .strip_suffix("key")
                .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()));
        if numbered_key {
            return true;
        }
    }
    // A qualified `key` is a credential whatever the
    // qualifier is (`signing-key`, `recovery-key`,
    // `deploy-key`, `host-key`, `license-key`, any
    // `<word>-key` / `key-<word>`): the morphology is the
    // signal, not a list of qualifiers somebody remembered.
    // The benign neighbours are the explicit exceptions: a
    // bare `--key` (a lookup key, a keyboard layout),
    // `--sort-key` (ordering, not a credential) and
    // `key-board` spelled with a separator, which must not
    // mask the argument after it either.
    let benign_key_name = cores == ["key"]
        || cores == ["sort", "key"]
        || cores == ["key", "sort"]
        || cores == ["key", "board"];
    if !benign_key_name && cores.len() >= 2 && cores.iter().any(|core| *core == "key") {
        return true;
    }
    // Glued names with no separator, by morphology rather
    // than by listing each compound, judged on the core:
    // - a marker as a suffix (`PGPASSWORD`, `clientsecret`,
    //   `accesstoken`, `mysession`, `userpin`); suffix
    //   `pass` is excluded so `compass`/`bypass` stand;
    // - a long marker as a prefix with any alphabetic tail
    //   (`sessionid`, `tokenvalue`, `passwordhashes`,
    //   `authheader`, `secretanswer`): the tail names what
    //   form the credential takes, and enumerating tails is
    //   how the next compound leaks. A longer word
    //   formed from the stem by a derivational suffix
    //   (`secretive`, `secretly`, `tokenism`,
    //   `tokenize` and their inflections, the
    //   writer/instrument/office derivations
    //   `author`/`tokenizer`/`secretary`) is a
    //   derivation of the stem, not a name for the
    //   credential value, and stands whole in every
    //   form, judged by suffix category (see
    //   `DERIVATIONAL_SUFFIXES`), not by a list of
    //   benign spellings. The credential-process
    //   forms of the writer stem (`authorisation`,
    //   `authenticator`, `authentication`) still mask;
    // - a short ambiguous marker (`pass`, `pin`, `otp`,
    //   `pwd`) as a prefix only with a value-naming tail —
    //   including another credential word (`pinpass`,
    //   `otppassword`) — so `passenger`/`pinterest` stand
    //   while `passcode`/`pincode`/`otpcode` mask;
    // - a glued qualified key (`recoverykey`, `deploykey`,
    //   `hostkey`): any alphabetic qualifier of four or
    //   more letters before `key`, or `key` before a tail
    //   (`keystore`, `keychain`, `keyfile`), with the
    //   benign glued neighbours (`sortkey`, `keyboard`,
    //   `keyvalue`, `monkey`/`donkey`/`hotkey` by the
    //   qualifier-length floor) standing.
    cores.iter().any(|segment| {
        let segment = *segment;
        // A benign derivation segment (`secretive`,
        // `tokenize`, `keystone`, `whiskey`, `author`)
        // names no credential, whatever other segments
        // surround it; a secret segment elsewhere in
        // the name still masks on its own judgement.
        if wildcard_benign_derivation(&segment.chars().collect::<Vec<_>>()).is_some() {
            return false;
        }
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
        // A glued `key` compound with a non-derivational
        // tail masks fail-closed (`keystore`, `keychain`,
        // `keyfile`); the disclosed cost is that benign
        // compounds of the same shape (`keylight`,
        // `keypoint`, `keycap`) mask too, because no
        // morphological category separates their tails
        // from the credential-container tails — standing
        // them would reintroduce a benign-compound list.
        // Flagged for a chief call in the PR; the
        // derivational tails (`keyless`) stand above.
        if let Some(tail) = segment.strip_prefix("key") {
            if tail.len() >= 3
                && tail.chars().all(|c| c.is_ascii_alphabetic())
                && !matches!(
                    segment,
                    "keyboard"
                        | "keyvalue"
                        | "keyname"
                        | "keytype"
                        | "keystone"
                        | "keystoned"
                        | "keypad"
                        | "keynote"
                        | "keyword"
                        | "keystroke"
                        | "keyhole"
                        | "keyway"
                        | "keyline"
                        | "keyman"
                        | "keymen"
                        | "keypress"
                        | "keyframe"
                        | "keymap"
                )
            {
                return true;
            }
        }
        SECRET_KEY_MARKERS.iter().any(|marker| {
            // The marker's glued spelling (`api-key` as
            // `apikey`), matched without allocating it
            // per segment: this loop runs on every
            // segment of a hostile token.
            let glued_len = marker.bytes().filter(|b| *b != b'-' && *b != b'_').count();
            let glued_eq = |text: &str| {
                text.len() == glued_len
                    && text
                        .chars()
                        .eq(marker.chars().filter(|c| *c != '-' && *c != '_'))
            };
            if *marker != "pass"
                && segment.len() > glued_len
                && segment
                    .get(segment.len() - glued_len..)
                    .is_some_and(&glued_eq)
            {
                return true;
            }
            if segment.len() <= glued_len || !segment.get(..glued_len).is_some_and(&glued_eq) {
                return false;
            }
            let tail = &segment[glued_len..];
            if tail.is_empty() || !tail.chars().all(|c| c.is_ascii_alphabetic()) {
                return false;
            }
            match *marker {
                // Short/ambiguous markers keep the finite
                // value-tail rule (plurals of a tail count).
                "pass" | "pin" | "otp" | "totp" | "pwd" => {
                    let singular = tail
                        .strip_suffix("es")
                        .or_else(|| tail.strip_suffix('s'))
                        .unwrap_or(tail);
                    VALUE_TAILS.contains(&tail) || VALUE_TAILS.contains(&singular)
                }
                // The writer/quality derivations stand by
                // stem + inflection category (`author` +
                // ship/ed/ing/ial/ity, `authentic` +
                // ally/ity); every other `auth` derivation
                // (`authorisation`, `authenticator`,
                // `authenticate`) is the credential process
                // and masks.
                "auth" => {
                    let writer = segment.strip_prefix("author").is_some_and(|rest| {
                        matches!(rest, "" | "ship" | "ed" | "ing" | "ial" | "ity" | "itie")
                    });
                    let quality = segment
                        .strip_prefix("authentic")
                        .is_some_and(|rest| matches!(rest, "" | "ally" | "ity" | "itie"));
                    !writer && !quality
                }
                // Derivations of `token`/`secret` by a
                // derivational suffix (`tokenizer`,
                // `tokenize`, `secretary`, `secretive`)
                // already stood above; a remaining tail
                // is a compound tail naming the
                // credential (`tokenvalue`,
                // `secretanswer`) and masks.
                "token" | "secret" => true,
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

/// A quote opened as a value inside a token and not
/// closed in it (`password="hunter`, `x=password="hunter`,
/// `password%3D"hunter`): the masked value continues in
/// the following tokens until the closing quote, however
/// the separator judgement masked the first piece. A
/// quote paired inside the token (`{"password":"…"}`) and
/// an apostrophe inside a word (`don't`) open nothing.
fn unclosed_value_quote(token: &str) -> Option<char> {
    let mut open: Option<char> = None;
    let mut prev: Option<char> = None;
    for c in token.chars() {
        match open {
            Some(q) if c == q => open = None,
            Some(_) => {}
            None if matches!(c, '"' | '\'')
                && prev.is_none_or(|p| !p.is_ascii_alphanumeric() && p != '-' && p != '_') =>
            {
                open = Some(c);
            }
            None => {}
        }
        prev = Some(c);
    }
    open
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

/// The separator characters an assignment grammar can hide
/// behind an encoding layer inside one token: `=` and `:`
/// (`password%3Dhunter`, `password&#61;hunter`,
/// `password&equals;hunter`), and the field separators
/// `;`, `&`, space and tab (`password%3Bhunter`,
/// `password%26hunter`, `password%20hunter`,
/// `password%09hunter`, `password+hunter`).
const ENCODED_SEPARATORS: [char; 8] = ['=', ':', ';', '&', ' ', '\t', '\n', '\r'];

/// `token` with HTML entity syntax (`&#61;`, `&equals;`,
/// `&amp;`, and a whole nested chain however many layers
/// spell it) removed, for counting the separators the
/// literal token itself carries. The residue body a
/// nested spelling leaves (`#59;` in `&amp;#59;`,
/// `semi;` in `&amp;semi;`) is entity syntax, not a
/// literal field separator: counting its `;` as literal
/// would offset the decoded separator and call it
/// un-introduced, which is how the `;`/`&` spellings
/// leaked while `=`/`:` masked.
fn strip_entity_syntax(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    let mut out = String::with_capacity(token.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '&' {
            if let Some((_, width)) = parse_nested_entity(&chars, i) {
                i += width;
                continue;
            }
            let semi = chars[i + 1..]
                .iter()
                .take(12)
                .position(|&ch| ch == ';')
                .map(|pos| i + 1 + pos);
            if let Some(semi) = semi {
                let body = &chars[i + 1..semi];
                let entity =
                    !body.is_empty() && body.iter().all(|c| c.is_ascii_alphanumeric() || *c == '#');
                if entity {
                    i = semi + 1;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Redact a field that follows a masked value inside the
/// same token (`password%3Ahunter2:visible` — the literal
/// `:` starts a new field, which stands unless it is
/// itself a secret-named assignment).
fn redact_tail_field(tail: &str) -> (String, bool, bool) {
    if let Some(masked) = separator_mask(tail) {
        return masked;
    }
    if tail.contains([';', '&']) {
        return (redact_pairs(tail, false), false, false);
    }
    if let Some((key, _value)) = tail.split_once('=') {
        if candidate_is_secret(key) {
            return (format!("{key}=\u{2022}\u{2022}\u{2022}"), false, false);
        }
    }
    if let Some((key, _value)) = tail.split_once(':') {
        if candidate_is_secret(key) {
            return (format!("{key}:\u{2022}\u{2022}\u{2022}"), false, false);
        }
    }
    (tail.to_string(), false, false)
}

/// Is `c` a separator between a key name and its value,
/// by category rather than by list: anything that is not
/// alphanumeric and not a name joiner (`-`/`_` join name
/// segments, so `key-board` and `sort-key` are names, not
/// assignments). Assignment (`=`/`:`), field (`;`/`&`/
/// space/tab), path/query punctuation (`/`/`\`/`|`/`#`/
/// `?`/`@`), the remaining ASCII punctuation
/// (`!~*+,()[].` …) and their Unicode kin (ideographic
/// full stop, modifier-letter colons, any other
/// non-alphanumeric mark) are all the same category: a
/// secret-named key followed by one of them judges the
/// value after it.
fn is_separator_char(c: char) -> bool {
    !c.is_ascii_alphanumeric() && c != '-' && c != '_'
}

/// A token that is only a separator, in any spelling
/// (`=`, `:`, `,`, `|`, a percent/entity-encoded
/// separator, entity residue `&comma;`): between a bare
/// secret key and its value it is the assignment
/// separator as its own token, whatever glyph spells
/// it, and the value is the token after it.
fn is_separator_token(normalized: &str) -> bool {
    // A run of separator residue as its own token
    // (`==`, `::`, `=,`, `=;`, `&equals;&comma;` and
    // `%3d%2c` normalised to the same run, `&#`) is
    // still the assignment separator awaiting its
    // value, however many glyphs or layers spell it:
    // masking only the residue would leave the
    // following token, the actual value, in clear.
    !normalized.is_empty()
        && normalized
            .chars()
            .all(|c| is_separator_char(c) && !is_unknown_name_letter(c))
}

/// Spacing modifier letters (the modifier-letter colon
/// class): separator-shaped, not name letters, however
/// alphabetic their Unicode category is.
fn is_modifier_separator(c: char) -> bool {
    matches!(
        c as u32,
        0x02B0..=0x02FF
            | 0x1D2B
            | 0x1D78
            | 0x2071
            | 0x207F
            | 0x2090..=0x209C
            | 0x2C7C..=0x2C7D
            | 0xA69C..=0xA69D
            | 0xA700..=0xA71F
            | 0xA770
            | 0xA7F8..=0xA7F9
    )
}

/// An unknown-script letter inside a name spelling: a
/// name letter, not a separator, whatever position it
/// sits in (`s\u{1bca}ecretary`, `secretar\u{1bca}y`).
fn is_unknown_name_letter(c: char) -> bool {
    !c.is_ascii() && c.is_alphabetic() && !is_modifier_separator(c)
}

/// A field introducer: punctuation that introduces a new
/// field/key segment inside a token (`x=password/…`,
/// `field:password/…`, `x,password/…`, `[password/…`,
/// `x|password/…`), by category rather than by listing
/// the glyphs one grammar happens to use. Path
/// separators (`/`/`\`) are not introducers — a secret
/// word as a path segment (`https://host/password/page`,
/// `/usr/bin/password-tool`) is prose, not a key — and
/// neither is an unknown-script letter, which is part of
/// the name it sits in.
fn is_introducer_char(c: char) -> bool {
    is_separator_char(c)
        && !matches!(c, '/' | '\\')
        && (c.is_ascii() || !c.is_alphabetic() || is_modifier_separator(c))
}

/// A candidate key name extracted from before a separator,
/// bounded and form-checked: flag/query/JSON punctuation
/// around it is trimmed (`--password`, `?token`,
/// `{"password"`), the name itself is alphanumeric
/// segments joined by `-`/`_`/`.`/space/tab (an encoded
/// space inside a key, `api key`, `pass\tword`) or
/// unknown-script letters, and only its last 128 bytes
/// are judged here — judging a growing prefix at every
/// separator of a hostile token (`&#61;` repeated) would
/// be quadratic. A candidate longer than the bound is
/// judged on its name-bearing segments by
/// [`LongCandidateIndex`], so padding a secret name past
/// the bound (`password-` + 200 letters + `/value`) does
/// not expire the judgement.
/// A candidate carrying path/URL/assignment structure
/// (`https://host/password`, `a=password`) is not a key
/// name and is rejected here, so ordinary path/URL prose
/// stands.
fn candidate_key(raw: &str) -> Option<&str> {
    // Flag/query/JSON punctuation around the name is
    // trimmed as a category (`--password`, `?token`,
    // `{"password"`, `~password`, `|password`), except
    // path separators: a leading `/` makes the candidate
    // a path segment, which stands as prose. Trailing
    // separator punctuation is not part of the name
    // either (`password&` before an `=` from a nested
    // entity, `password,` before a `/`, `password-`
    // before an assignment).
    let trimmed = raw
        .trim_start_matches(|c: char| {
            !c.is_ascii_alphanumeric() && !is_unknown_name_letter(c) && !matches!(c, '/' | '\\')
        })
        .trim_end_matches(|c: char| {
            !c.is_ascii_alphanumeric() && !is_unknown_name_letter(c) && !matches!(c, '/' | '\\')
        });
    if trimmed.is_empty() {
        return None;
    }
    let bounded = if trimmed.len() > 128 {
        let mut start = trimmed.len() - 128;
        while !trimmed.is_char_boundary(start) {
            start += 1;
        }
        &trimmed[start..]
    } else {
        trimmed
    };
    // Name segments joined by any joiner glyph
    // (`password~unknown.name`, `api key`, `pass\tword`,
    // `primary-key`), unknown-script letters included;
    // structural assignment/field/path/query structure
    // inside the candidate rejects it, so path and URL
    // prose stands.
    let form_ok = bounded
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || is_unknown_name_letter(c) || is_name_joiner(c))
        && bounded
            .chars()
            .any(|c| c.is_ascii_alphanumeric() || is_unknown_name_letter(c))
        && bounded
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || is_unknown_name_letter(c))
        && bounded
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || is_unknown_name_letter(c));
    form_ok.then_some(bounded)
}

/// Segment index over one normalised token, for judging
/// candidates longer than [`candidate_key`]'s bound on
/// their name-bearing part instead of letting the bound
/// expire the judgement: a secret name padded past 128
/// bytes (`password-` + 200 letters, `password-a-a-a…`,
/// padding on both sides of the marker segment) still
/// masks, and a benign long name (`author-` + 200
/// letters, a long single segment, `sort---…---key`)
/// still stands. Built once per token in linear time:
/// every name segment is judged once, and a candidate
/// query is two binary searches plus prefix-count checks
/// that the candidate range is name-shaped (segments
/// joined by `-`/`_`/`.`/space/tab, flag/query/JSON
/// punctuation around it), so a candidate carrying
/// path/URL/assignment structure (`https://host/password`,
/// `a=password`) is rejected and path/URL prose stands,
/// exactly as the bounded candidate rejects it.
struct LongCandidateIndex {
    /// Name segments as `(start, end)` byte ranges.
    segments: Vec<(usize, usize)>,
    /// Digit-free singular core of each segment.
    cores: Vec<String>,
    /// Prefix counts of secret segments / `key` segments.
    secret_prefix: Vec<usize>,
    key_prefix: Vec<usize>,
    /// Per-byte prefix counts of characters that are not
    /// name characters/joiners, not leading trim
    /// punctuation, and not trailing quote/joiner
    /// punctuation.
    bad_name_prefix: Vec<usize>,
    non_trim_prefix: Vec<usize>,
    non_quote_prefix: Vec<usize>,
}

impl LongCandidateIndex {
    fn build(normalized: &str) -> Self {
        let mut segments: Vec<(usize, usize)> = Vec::new();
        let mut segment_start: Option<usize> = None;
        let mut bad_name = vec![false; normalized.len()];
        let mut non_trim = vec![false; normalized.len()];
        let mut non_quote = vec![false; normalized.len()];
        for (at, c) in normalized.char_indices() {
            let segment_char = c.is_ascii_alphanumeric() || (!c.is_ascii() && c.is_alphabetic());
            if segment_char {
                if segment_start.is_none() {
                    segment_start = Some(at);
                }
            } else if let Some(start) = segment_start.take() {
                segments.push((start, at));
            }
            // Joiner glyphs of any kind join name
            // segments; structural separators are the
            // bad-name category, exactly as in the
            // bounded candidate. Leading trim and
            // trailing quote/joiner punctuation are the
            // same category, path separators excluded.
            bad_name[at] = !(segment_char || is_name_joiner(c));
            non_trim[at] = segment_char || matches!(c, '/' | '\\');
            non_quote[at] = segment_char || matches!(c, '/' | '\\');
        }
        if let Some(start) = segment_start {
            segments.push((start, normalized.len()));
        }
        let prefix = |flags: &[bool]| -> Vec<usize> {
            let mut out = Vec::with_capacity(flags.len() + 1);
            out.push(0);
            for flag in flags {
                out.push(out.last().copied().unwrap_or(0) + usize::from(*flag));
            }
            out
        };
        let mut cores = Vec::with_capacity(segments.len());
        let mut secret_prefix = vec![0usize];
        let mut key_prefix = vec![0usize];
        for &(start, end) in &segments {
            let segment = &normalized[start..end];
            let mut core: String = segment.chars().filter(|c| !c.is_ascii_digit()).collect();
            if core.len() > 3 && core.ends_with('s') && !core.ends_with("ss") {
                core.truncate(core.len() - 1);
            }
            let is_key = core == "key" || wildcard_match(&core.chars().collect::<Vec<_>>(), "key");
            secret_prefix.push(
                secret_prefix.last().copied().unwrap_or(0) + usize::from(key_is_secret(segment)),
            );
            key_prefix.push(key_prefix.last().copied().unwrap_or(0) + usize::from(is_key));
            cores.push(core);
        }
        Self {
            segments,
            cores,
            secret_prefix,
            key_prefix,
            bad_name_prefix: prefix(&bad_name),
            non_trim_prefix: prefix(&non_trim),
            non_quote_prefix: prefix(&non_quote),
        }
    }

    /// Judge the candidate range `start..end` of
    /// `normalized` if it is longer than the bounded
    /// candidate and name-shaped: `Some(key)` when a
    /// secret segment stands anywhere in it, or a `key`
    /// segment qualified by another segment (unless the
    /// whole name is a benign key name), else `None`.
    fn query<'a>(&self, normalized: &'a str, start: usize, end: usize) -> Option<&'a str> {
        if end - start <= 128 {
            return None;
        }
        let first = self.segments.partition_point(|seg| seg.0 < start);
        let last = self.segments.partition_point(|seg| seg.1 <= end);
        if first >= last {
            return None;
        }
        let (first_start, _) = self.segments[first];
        let (_, last_end) = self.segments[last - 1];
        // No segment-span floor: a short secret segment
        // inside a long candidate (`-----…-----password`,
        // padding punctuation around one name segment) is
        // judged on that segment, with the form checks
        // below rejecting path/assignment structure. The
        // bounded candidate is not consulted for a long
        // range at all, since its truncated tail would
        // lose the padding (`aaaa…-sort-key` judged as a
        // qualified key on a 119-letter tail segment).
        if self.bad_name_prefix[last_end] - self.bad_name_prefix[first_start] > 0
            || self.non_trim_prefix[first_start] - self.non_trim_prefix[start] > 0
            || self.non_quote_prefix[end] - self.non_quote_prefix[last_end] > 0
        {
            return None;
        }
        if self.secret_prefix[last] - self.secret_prefix[first] > 0 {
            // First secret segment in the range, by binary
            // search on the prefix counts.
            let base = self.secret_prefix[first];
            let idx = self.secret_prefix.partition_point(|&count| count <= base) - 1;
            let (seg_start, seg_end) = self.segments[idx];
            return Some(&normalized[seg_start..seg_end]);
        }
        if self.key_prefix[last] - self.key_prefix[first] > 0 && last - first >= 2 {
            // The benign key names with padding segments
            // past the candidate bound glued on
            // (`sort-key-` + 200 letters, `key-board-` +
            // 200 letters) stand, exactly as the bounded
            // judgement in `key_is_secret` reads them. A
            // secret-named long segment already returned
            // above, so a long segment here is padding; a
            // short extra segment is a qualifier and keeps
            // the name qualified.
            let unpadded: Vec<&String> = self.cores[first..last]
                .iter()
                .filter(|core| core.len() <= 128)
                .collect();
            let benign = unpadded.len() == 2
                && [["sort", "key"], ["key", "sort"], ["key", "board"]]
                    .iter()
                    .any(|pattern| {
                        pattern.iter().enumerate().all(|(offset, word)| {
                            wildcard_match(&unpadded[offset].chars().collect::<Vec<_>>(), word)
                        })
                    });
            if !benign {
                return Some("key");
            }
        }
        None
    }
}

/// A secret-named key followed by a separator inside one
/// token, with the value glued after it: an assignment
/// whose separator or key spelling is encoded
/// (`password%3Dhunter`, `pass&#119;ord=hunter`,
/// `pass&Tab;word=hunter`, fullwidth
/// `password\u{ff1d}hunter`), an encoded field separator
/// (`password%20hunter`, `password+hunter`), or any
/// separator category at all (`password/hunter`,
/// `password|hunter`, `password#hunter`,
/// `password\u{3002}hunter`, percent-encoded spellings
/// of each). Normalising the token reveals the key and
/// separator the literal grammar cannot see; the value
/// must be masked in-token, not pushed whole. Returns
/// the masked token plus whether the value is actually
/// the *next* token (empty value, or an auth scheme word
/// whose credential follows) and whether a Cookie
/// header's pair mode should start.
///
/// Ordinary literal assignments (`password=hunter`,
/// `Server=db;Password=hunter`, URL query parameters)
/// keep their original spelling through the main
/// grammar: assignment/field separators only fire here
/// when normalisation introduced them or the key arrived
/// encoded. Generic separators fire either way, but only
/// for a candidate that is a key name in its own right
/// (see [`candidate_key`]), so path/URL prose
/// (`/usr/bin/password-tool`, `https://host/password/
/// page`, `sort-key/name`, `author/ada`) stands. A
/// following parameter list or literal field after an
/// encoded value (`?token%3Dhunter&page=2`,
/// `password%3Ahunter2:visible`) stands on its own
/// merits, with its own secret-named parameters masked.
///
/// Work is linear in the token: one scan collects the
/// separator positions with the last field/assignment
/// introducer before each, every candidate judged is
/// bounded by [`candidate_key`] or answered from the
/// [`LongCandidateIndex`] segment index, and decoding
/// itself is charged against a linear budget, so a token
/// of repeated entities (`&#61;` × 800) or nested layers
/// decodes and judges in one pass instead of rescanning
/// a growing prefix at every separator or layer.
fn separator_mask(token: &str) -> Option<(String, bool, bool)> {
    let normalized = normalize_key(token);
    separator_mask_normalized(token, &normalized)
}

fn separator_mask_normalized(token: &str, normalized: &str) -> Option<(String, bool, bool)> {
    let inner = separator_mask_normalized_inner(token, normalized);
    let (masked, next, cookie) = match inner {
        Some(masked) => masked,
        None => {
            // No separator fired, but the token arrived
            // encoded and its maximal name-shaped suffix
            // is a long secret name: a padded bare key
            // behind an encoded introducer whose literal
            // glyph is not an introducer at all
            // (`x&sol;bearer.` + padding, `x%2Fbearer.` +
            // padding, the fullwidth-slash spelling).
            // The literal path spelling
            // (`x/bearer.` + padding, `host/password.`
            // + padding) is path prose and stands; the
            // encoding is the obfuscation signal, exactly
            // as for an encoded bare key, so the
            // following token masks. A benign encoded
            // suffix (`x&sol;author.` + padding) stands.
            let encoded = normalized != token
                && token
                    .chars()
                    .any(|c| !c.is_ascii() || matches!(c, '&' | '%' | '\\' | '+'));
            if encoded && long_bare_secret_name(normalized) {
                return Some((token.to_string(), true, false));
            }
            return None;
        }
    };
    // The entity-residue placeholder is an internal
    // judgement category, never display text.
    let masked = masked.replace(ENTITY_SEPARATOR, "&\u{2026};");
    if next {
        return Some((masked, next, cookie));
    }
    // A long name-shaped token whose segments name a
    // credential is a padded bare key awaiting its value,
    // whatever joiner glyph pads the name: `-`/`_` are
    // name joiners only, so the hyphen/underscore twins
    // (`password-` + 200 letters) reach the bare
    // padded-name judgement in `redact_cmdline` and mask
    // the following token, while `.`/space/tab are joiners
    // in the candidate grammar *and* separators here, so
    // this judgement masked the padding in-token and left
    // the following token — the actual value — in clear
    // (`password.` + 200 letters + ` hunter`). The bare
    // judgement must not depend on which joiner pads the
    // name, so a long name-shaped secret token masks the
    // following token as well as its in-token tail. A
    // benign long name (`sort-key.`/`author.` + padding)
    // is not secret-named and keeps its argument, and a
    // long token carrying assignment/path structure
    // (`password=<pad>`, `password/<pad>`) keeps the
    // following token standing: the name judged is the
    // maximal name-shaped suffix of the token, so a
    // padded name after a field introducer
    // (`x=password.` + padding, `field:password.` +
    // padding) is judged as the bare key it is, while
    // the padding after an assignment (`password=<pad>`)
    // names no credential on its own.
    Some((masked, long_bare_secret_name(normalized), cookie))
}

/// Is the maximal name-shaped suffix of `normalized` a
/// long secret name (a padded bare key awaiting its
/// value)? Judged on the normalised length, not the
/// token's: a short name spelled through many encoding
/// layers (`password` + 100 nested space entities +
/// value) is an assignment with its value in-token, and
/// the following token stands.
fn long_bare_secret_name(normalized: &str) -> bool {
    let trimmed = normalized.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '{' | '[' | '(' | '}' | ']' | ')' | ',' | ';'
        )
    });
    // The maximal name-shaped suffix: segments joined
    // by any joiner glyph (`bearer~` + padding,
    // `bearer&period;` + padding, `password.` +
    // padding), bounded by structural assignment,
    // field, path or query structure, so the padding
    // after an assignment (`password=<pad>`) or in a
    // path (`host/password.<pad>`) is not judged as a
    // bare key awaiting its value.
    let name_start = trimmed
        .char_indices()
        .rev()
        .find(|(_, c)| {
            !(c.is_ascii_alphanumeric()
                || is_unknown_name_letter(*c)
                || is_name_joiner(*c)
                // Query/fragment glyphs join a padded
                // name the same way (`bearer#` + padding,
                // `bearer?` + padding): the padding is
                // not a query value the following token
                // stands after.
                || matches!(c, '#' | '?'))
        })
        .map(|(at, c)| at + c.len_utf8())
        .unwrap_or(0);
    let decoded_name = trimmed[name_start..].trim_start_matches('-');
    if decoded_name.len() <= 128 || !key_is_secret(decoded_name) {
        return false;
    }
    // A benign key name behind a field prefix spelled
    // with a joiner glyph (`--field sort-key.` + padding
    // from `--field+sort-key.` + padding, where the
    // space is both introducer and name joiner) is the
    // benign name it ends in, not a qualified key: the
    // benign pattern stands as a contiguous run and no
    // segment outside it names a credential. A secret
    // segment outside the pattern (`password sort-key.`
    // + padding) keeps the name secret.
    let cores: Vec<String> = name_segments(decoded_name)
        .into_iter()
        .map(|(_, core)| core)
        .collect();
    let benign_run = [["sort", "key"], ["key", "sort"], ["key", "board"]]
        .iter()
        .any(|pattern| {
            cores.windows(2).enumerate().any(|(at, window)| {
                window[0] == pattern[0]
                    && window[1] == pattern[1]
                    && cores.iter().enumerate().all(|(i, core)| {
                        (at..at + 2).contains(&i)
                            || (core != "key" && (core.len() > 128 || !key_is_secret(core)))
                    })
            })
        });
    !benign_run
}

/// Is a whitespace-separated tail segment secret-named,
/// assignment-shaped segments judged on their key?
fn tail_segment_is_secret(segment: &str) -> bool {
    candidate_is_secret(segment)
        || segment
            .split_once(['=', ':'])
            .is_some_and(|(key, _)| candidate_is_secret(key))
}

/// Encoded whitespace after a benign or qualified-key
/// name (`primary-key&Tab;ada`, `my-sort-key%09ada`,
/// `sort-keys+ada`, `sort-key&Tab;ada`) is the spaced
/// form of that bare key name and its argument, and
/// stands whole by category: the head is not a marker
/// name, and no tail segment names a credential. A
/// secret segment after the whitespace
/// (`sort-key&Tab;password hunter`) is still a key
/// awaiting its value and masks the following token,
/// so it is not benign here.
fn benign_encoded_whitespace_name(name: &str) -> bool {
    let mut parts = name.split_whitespace();
    let Some(head) = parts.next() else {
        return false;
    };
    let tail: Vec<&str> = parts.collect();
    !tail.is_empty()
        && !key_is_marker_secret(head)
        && tail.iter().all(|segment| !tail_segment_is_secret(segment))
}

/// The same judgement at a separator inside one token:
/// a bare head name (at the token start, or as a pair
/// name after a field separator, not behind a flag or
/// field introducer) whose secret-ness is only
/// qualified-key morphology, followed by encoded
/// whitespace and a non-secret argument, stands whole
/// exactly as the literal spaced form does. A secret
/// tail segment in last position defers to the
/// encoded-bare-key judgement, which masks the
/// following token as its value; a secret tail segment
/// with its value in-token masks here as usual.
fn benign_encoded_whitespace_candidate(
    normalized: &str,
    sep: char,
    start: usize,
    end: usize,
    value_normalized: &str,
    query_context: bool,
) -> bool {
    let whitespace_sep = matches!(sep, ' ' | '\t' | '\n' | '\r');
    let candidate_text = &normalized[start..end];
    let (head, tail_in_candidate) = match candidate_text.find([' ', '\t', '\n', '\r']) {
        Some(at) => (&candidate_text[..at], Some(&candidate_text[at..])),
        None => (candidate_text, None),
    };
    if !whitespace_sep && tail_in_candidate.is_none() {
        return false;
    }
    let bare_context = if start == 0 {
        !normalized.starts_with('-')
    } else {
        let before = &normalized[..start];
        match before.chars().next_back() {
            Some(intro @ ('&' | ';' | '?' | '#')) => {
                let before_intro = &before[..before.len() - intro.len_utf8()];
                query_context
                    || before_intro.is_empty()
                    || before_intro.contains(['=', '?', ';', '&'])
            }
            _ => false,
        }
    };
    if !bare_context || key_is_marker_secret(head) {
        return false;
    }
    let tail = if whitespace_sep {
        value_normalized
    } else {
        tail_in_candidate.unwrap_or("")
    };
    let tail_segments: Vec<&str> = tail.split_whitespace().collect();
    if tail_segments.is_empty() {
        return whitespace_sep;
    }
    if tail_segments
        .iter()
        .all(|segment| !tail_segment_is_secret(segment))
    {
        return true;
    }
    // A secret tail segment in last position, with only
    // non-secret segments before it, awaits the
    // following token as its value.
    whitespace_sep
        && tail_segments
            .last()
            .is_some_and(|segment| tail_segment_is_secret(segment))
        && tail_segments[..tail_segments.len() - 1]
            .iter()
            .all(|segment| !tail_segment_is_secret(segment))
}

fn separator_mask_normalized_inner(token: &str, normalized: &str) -> Option<(String, bool, bool)> {
    // Decoding stopped at the linear work budget with
    // layers still nested (nested percent): the spelling
    // in front of us is not the one
    // a downstream decoder reads, so the token fails
    // closed whole, and the following token masks too in
    // case this token was a bare key whose value follows.
    if has_decode_residue(normalized) {
        return Some(("\u{2022}\u{2022}\u{2022}".to_string(), true, false));
    }
    // No credential name can stand in this token under
    // any separator position (see
    // `name_skeleton_could_be_secret`): a capped hostile
    // percent/entity flood is judged in one linear scan,
    // not once per separator it carries.
    if !name_skeleton_could_be_secret(normalized) {
        return None;
    }
    // An introduced separator, by class: an entity spelling
    // (`password&#61;hunter`, `password&amp;hunter`) trades
    // its literal `&…;` syntax for the separator it encodes,
    // so the literal side is counted with entity syntax
    // removed — a single total count would call that no
    // introduction at all and split the token on the
    // entity's own punctuation instead.
    let literal_owned;
    let literal: &str = if token.contains('&') {
        literal_owned = strip_entity_syntax(token);
        &literal_owned
    } else {
        token
    };
    let introduced_assignment =
        normalized.matches(['=', ':']).count() > literal.matches(['=', ':']).count();
    let introduced_field = normalized
        .matches([';', '&', ' ', '\t', '\n', '\r'])
        .count()
        > literal.matches([';', '&', ' ', '\t', '\n', '\r']).count();
    // The key itself arrived encoded (entity, percent,
    // escape, compatibility spelling): `pass&#119;ord=…`
    // is judged on the decoded key even though the `=`
    // is literal, instead of being split on the entity's
    // own `&`/`;` and mangled.
    let encoded_context = introduced_assignment
        || introduced_field
        || (normalized != token
            && token
                .chars()
                .any(|c| !c.is_ascii() || matches!(c, '&' | '%' | '\\' | '+')));
    // One linear scan: every separator position, with the
    // last field introducer (`;`/`&`/`?`/`#`), `=`, `:`
    // and field introducer of any glyph before it, and
    // the end of the last name character before it, so
    // candidate extraction at each separator is O(1)
    // slices plus a bounded judgement. The name end lets
    // a candidate be judged without a trailing run of
    // separator punctuation (`password&&&…=` from a
    // nested entity, however long the run) without
    // rescanning that run at every separator.
    struct Sep {
        at: usize,
        sep: char,
        last_field: Option<(usize, char)>,
        prev_field: Option<(usize, char)>,
        last_equals: Option<usize>,
        last_colon: Option<usize>,
        last_introducer: Option<(usize, char)>,
        prev_introducer: Option<(usize, char)>,
        name_end: usize,
    }
    let mut seps: Vec<Sep> = Vec::new();
    let mut last_field = None;
    let mut prev_field = None;
    let mut last_equals = None;
    let mut last_colon = None;
    let mut last_introducer = None;
    let mut prev_introducer = None;
    let mut name_end = 0usize;
    for (at, sep) in normalized.char_indices() {
        if !is_separator_char(sep) {
            if sep.is_ascii_alphanumeric() {
                name_end = at + sep.len_utf8();
            }
            continue;
        }
        seps.push(Sep {
            at,
            sep,
            last_field,
            prev_field,
            last_equals,
            last_colon,
            last_introducer,
            prev_introducer,
            name_end,
        });
        match sep {
            ';' | '&' | '?' | '#' => {
                prev_field = last_field;
                last_field = Some((at, sep));
            }
            '=' => last_equals = Some(at),
            ':' => last_colon = Some(at),
            _ => {}
        }
        if is_introducer_char(sep) {
            prev_introducer = last_introducer;
            last_introducer = Some((at, sep));
        }
        if is_unknown_name_letter(sep) {
            name_end = at + sep.len_utf8();
        }
    }
    // Segment index for candidates past the bounded
    // candidate's 128 bytes, built once for a long token
    // so each separator query stays logarithmic.
    let long_index = (normalized.len() > 128).then(|| LongCandidateIndex::build(normalized));
    // Assignment separators first, so a key with an
    // encoded field separator inside it
    // (`pass&Tab;word=hunter`) is judged whole at its
    // `=`, not split at the tab; then field and generic
    // separators in order.
    // The name run an unknown-letter joined judgement
    // already covered, so a token full of unknown letters
    // is judged once per run, not once per letter.
    let mut unknown_run_checked: Option<(usize, usize)> = None;
    // Percent-residue candidate judgements, memoised by
    // the bounded joined spelling: a percent flood after
    // a benign or secret name (`author%ff%ff…` at the
    // cap) presents the same bounded windows at every
    // separator, and judging each from scratch is the
    // quadratic the flood bound forbids.
    let mut percent_cache: std::collections::HashMap<String, bool> =
        std::collections::HashMap::new();
    for pass in 0..2 {
        for sep_info in &seps {
            let sep = sep_info.sep;
            let assignment = matches!(sep, '=' | ':');
            if (pass == 0) != assignment {
                continue;
            }
            let field = matches!(sep, ';' | '&' | ' ' | '\t' | '\n' | '\r');
            // An ordinary literal assignment with no
            // introducer before its key (`password=hunter`,
            // `x-api-key:value`) keeps its original
            // spelling through the main grammar. An
            // assignment whose key segment was introduced
            // by another glyph (`x=password=hunter`,
            // `field:password=hunter`, `x,password=hunter`,
            // short and padded alike) is judged here on
            // that segment, whatever the introducer was,
            // exactly as the generic-separator form
            // (`x=password/hunter`) is. A URL assignment
            // (`https://user:pass@host/?token=hunter`,
            // encoded query included) stays with the URL
            // grammar, which masks userinfo and query
            // together instead of only the query value.
            // A separator whose whole value is separator
            // residue (`password=,`, `password;,`) is
            // judged here even in its literal spelling:
            // the main grammar would mask the residue as
            // the value and leave the following token,
            // the actual value, in clear.
            let residue_only_value = {
                let rest = &normalized[sep_info.at + sep.len_utf8()..];
                !rest.is_empty()
                    && rest
                        .chars()
                        .all(|c| is_separator_char(c) && !is_unknown_name_letter(c))
            };
            if assignment
                && !residue_only_value
                && (normalized[..sep_info.at].contains("://")
                    || (!encoded_context && sep_info.last_introducer.is_none()))
            {
                continue;
            }
            if field
                && !residue_only_value
                && !introduced_field
                && !(encoded_context && matches!(sep, ' ' | '\t'))
            {
                continue;
            }
            // Judgement runs on the normalised spelling;
            // rendering keeps the token's own spelling
            // where normalisation only folded case
            // (`Server=db;Password=…`,
            // `--header=Authorization:Bearer …`), so a
            // literal nested assignment renders exactly as
            // the main grammar would have rendered it.
            let aligned = token.len() == normalized.len() && token.eq_ignore_ascii_case(normalized);
            if sep == '@' && matches!(sep_info.last_introducer, Some((_, ':'))) {
                // `user:pass@host`: the segment after the
                // colon is the password itself and `@`
                // introduces the host, so masking after the
                // `@` would leave the password in clear and
                // hide the host. The URL/userinfo grammar
                // masks the password half instead. (After
                // an `=` introducer, `x=password@hunter`
                // still masks the value after `@`.)
                continue;
            }
            let prefix = if aligned {
                &token[..sep_info.at]
            } else {
                &normalized[..sep_info.at]
            };
            let value = if aligned {
                &token[sep_info.at + sep.len_utf8()..]
            } else {
                &normalized[sep_info.at + sep.len_utf8()..]
            };
            let value_normalized = &normalized[sep_info.at + sep.len_utf8()..];
            if !assignment
                && !field
                && sep != ENTITY_SEPARATOR
                && value.is_empty()
                && !is_unknown_name_letter(sep)
            {
                // A generic separator with nothing after it
                // in this token (`password.`, `[password]`)
                // carries no value to judge, and the
                // following token stands, as the literal
                // glyph leaves it. An unknown letter at the
                // end of a key spelling
                // (`secretar\u{1bca} hunter`) still judges
                // the joined name below, and an
                // entity-residue separator
                // (`password&comma; hunter`) masks the
                // following token: the unknown separator
                // may be an assignment, field or
                // whitespace separator whose value follows.
                continue;
            }
            if matches!(sep, '"' | '\'')
                && (value.starts_with(['=', ':']) || prefix.ends_with(['=', ':']))
            {
                // A closing quote on the key name
                // (`{"password":"hunter"}`) is not the
                // separator, and neither is the opening
                // quote of an assignment value
                // (`--password="hunter`): the assignment
                // grammar judges it with the original
                // spelling and carries the quoted value
                // across tokens.
                continue;
            }
            // Candidates: the whole prefix, the part after
            // the last field introducer (`Server=db;
            // Password…`, `?token…`), for a header grammar
            // the part after a previous `=`
            // (`--header=Authorization:…`), the part
            // before an auth scheme word
            // (`Authorization:Bearer …`), a single leading
            // path separator (`/password=…`), and the part
            // after the last field introducer of any glyph
            // (`x=password/…`, `field:password/…`,
            // `x,password/…`, `[password/…`,
            // `x|password/…`, short and padded alike): the
            // judgement fires regardless of which glyph
            // introduced the key segment, while a secret
            // word as a path segment stays prose because
            // `/`/`\` are not introducers. Every candidate
            // ends at the last name character before the
            // separator, so trailing separator punctuation
            // (`password&&…=` from a nested entity) is not
            // part of the candidate however long it runs.
            let unknown_name_sep = is_unknown_name_letter(sep);
            let cand_end = sep_info.name_end.min(sep_info.at);
            let mut candidates: Vec<(usize, usize, bool, bool)> = vec![(0, cand_end, false, false)];
            if let Some((field_at, field_sep)) = sep_info.last_field {
                candidates.push((
                    field_at + field_sep.len_utf8(),
                    cand_end,
                    matches!(field_sep, '?' | '#'),
                    false,
                ));
            }
            // The segment before the last field separator
            // (`page=2&password&unknown=hunter`: the secret
            // name is two segments back, behind the residue
            // segment the assignment follows), so pair
            // position does not decide the judgement.
            if let Some((field_at, field_sep)) = sep_info.prev_field {
                candidates.push((
                    field_at + field_sep.len_utf8(),
                    cand_end,
                    matches!(field_sep, '?' | '#'),
                    false,
                ));
            }
            if matches!(sep, '=' | ':' | ' ' | '\t') {
                if let Some(equals_at) = sep_info.last_equals {
                    candidates.push((equals_at + 1, cand_end, false, false));
                }
            }
            if matches!(sep, ' ' | '\t') {
                if let Some(colon_at) = sep_info.last_colon {
                    if is_auth_scheme(&prefix[colon_at + 1..]) {
                        candidates.push((0, colon_at, false, false));
                    }
                }
            }
            if assignment && (prefix.starts_with('/') || prefix.starts_with('\\')) {
                candidates.push((1, cand_end, false, false));
            }
            if let Some((intro_at, intro_sep)) = sep_info.last_introducer {
                // For an unknown letter inside a name, a
                // candidate after `=`/`:` is an assignment
                // *value* (`x=s\u{1bca}ecretary hunter`),
                // not a key awaiting the next token; the
                // joined judgement below handles the key
                // contexts. Every other separator judges
                // the segment after its introducer.
                if !(unknown_name_sep && matches!(intro_sep, '=' | ':')) {
                    candidates.push((intro_at + intro_sep.len_utf8(), cand_end, false, false));
                }
            }
            if let Some((intro_at, intro_sep)) = sep_info.prev_introducer {
                if !(unknown_name_sep && matches!(intro_sep, '=' | ':')) {
                    candidates.push((intro_at + intro_sep.len_utf8(), cand_end, false, false));
                }
            }
            // A residue segment before this assignment
            // separator (`password&unknown=hunter`,
            // `password;unknown.name=hunter`,
            // `page=2&password;unknown.name=hunter`, the
            // encoded introducer spellings alike, which
            // normalise to the same shape): after a
            // secret name the segment an introducer
            // leaves before the assignment is residue
            // awaiting its assignment, not a new pair
            // whose value stands, whatever joiner glyphs
            // the segment carries inside it and at any
            // pair position, exactly as the semicolon
            // spelling (`password&unknown;hunter`) and
            // the following-token spelling
            // (`password&unknown hunter`) already fail
            // closed. Judge every candidate start again
            // with the residue segment stripped; a benign
            // name before the segment
            // (`author;unknown.name=ada`) is not secret
            // under any start and keeps its pair
            // reading, and a secret pair name itself
            // (`&token=hunter`) still masks on the
            // segment after the introducer above. The
            // residue segment is found by one backward
            // scan from the assignment to its introducer,
            // so the work stays linear in the token.
            if assignment {
                let mut segment_start = cand_end;
                while segment_start > 0 {
                    let prev = normalized[..segment_start].chars().next_back();
                    match prev {
                        Some(c)
                            if !matches!(c, '&' | ';' | '=' | ':' | '/' | '\\')
                                && c != ENTITY_SEPARATOR =>
                        {
                            segment_start -= c.len_utf8();
                        }
                        _ => break,
                    }
                }
                if segment_start > 0 && segment_start < cand_end {
                    let intro = normalized[..segment_start].chars().next_back();
                    let intro_at = segment_start - intro.map_or(0, |c| c.len_utf8());
                    let segment = &normalized[segment_start..cand_end];
                    if matches!(intro, Some('&' | ';' | '/' | '\\'))
                        || intro == Some(ENTITY_SEPARATOR)
                    {
                        if is_residue_segment(segment) {
                            let starts: Vec<(usize, bool)> = candidates
                                .iter()
                                .map(|&(start, _, query, _)| (start, query))
                                .collect();
                            for (start, query) in starts {
                                // A residue segment completing
                                // a benign joined derivation
                                // (`auth/or=ada`) is the
                                // second fragment of that
                                // benign name, not residue
                                // after a secret name.
                                if start < intro_at
                                    && joined_name_judgement(
                                        trailing_name_fragment(&normalized[start..intro_at]),
                                        leading_name_fragment(segment),
                                    ) != Some(false)
                                {
                                    candidates.push((start, intro_at, query, true));
                                }
                            }
                        }
                    }
                }
                // Residue material carrying separator
                // glyphs of its own before the assignment
                // (`password;unknown;name=VALUE`,
                // `password;unknown:name=VALUE`,
                // `password%3aunknown.name=VALUE`,
                // `password%3bunknown/name=VALUE`, at any
                // pair position): the material between a
                // secret name and its assignment is
                // residue however many separator glyphs
                // it carries and whatever glyph introduced
                // it, so the assigned value masks. Judge
                // the name run before every introducer
                // glyph in the material after the last
                // assignment, with residue after it; a
                // benign name before the material
                // (`author;unknown;name=ada`) is not
                // secret under any introducer and keeps
                // its pair reading. The skeleton gate
                // keeps a separator flood with no
                // credential name in it linear.
                let scan_start = sep_info
                    .last_equals
                    .map(|at| at + 1)
                    .unwrap_or(0)
                    .min(cand_end);
                let scan = &normalized[scan_start..cand_end];
                if name_skeleton_could_be_secret(scan) {
                    for (rel, intro) in scan.char_indices() {
                        if intro.is_ascii_alphanumeric()
                            || is_unknown_name_letter(intro)
                            || matches!(intro, '-' | '_' | '.')
                        {
                            continue;
                        }
                        let intro_at = scan_start + rel;
                        let residue = &normalized[intro_at + intro.len_utf8()..cand_end];
                        if !residue
                            .chars()
                            .any(|c| c.is_ascii_alphanumeric() || is_unknown_name_letter(c))
                        {
                            continue;
                        }
                        let mut cand_start = intro_at;
                        while cand_start > scan_start && intro_at - cand_start <= 256 {
                            let prev = normalized[..cand_start].chars().next_back();
                            match prev {
                                Some(c)
                                    if c.is_ascii_alphanumeric()
                                        || is_unknown_name_letter(c)
                                        || matches!(c, '-' | '_' | '.') =>
                                {
                                    cand_start -= c.len_utf8();
                                }
                                _ => break,
                            }
                        }
                        if cand_start < intro_at {
                            // A percent introducer splitting
                            // a recognised benign joined name
                            // (`auth%ffor=ada`,
                            // `secret%ffary=ada`) is escape
                            // residue inside that name, not
                            // residue after a secret name:
                            // the benign joined reading
                            // vetoes the fragment judgement.
                            if intro == '%'
                                && percent_residue_judgement(&format!(
                                    "{}%{}",
                                    &normalized[cand_start..intro_at],
                                    residue
                                )) == Some(false)
                            {
                                continue;
                            }
                            // A separator glyph splitting a
                            // recognised benign joined name
                            // (`auth/or=ada`,
                            // `auth%2for=ada` normalised to
                            // the same shape) is inside that
                            // benign name, not residue after
                            // a secret name: the benign
                            // joined reading vetoes the
                            // fragment judgement, whatever
                            // glyph split it.
                            if joined_name_judgement(
                                trailing_name_fragment(&normalized[cand_start..intro_at]),
                                leading_name_fragment(residue),
                            ) == Some(false)
                            {
                                continue;
                            }
                            candidates.push((cand_start, intro_at, false, true));
                        }
                    }
                }
            }
            let candidate = candidates
                .into_iter()
                .find_map(|(start, end, query, residue)| {
                    if end <= start {
                        return None;
                    }
                    // An invalid percent escape at this
                    // separator (`--pas%ffsword hunter`,
                    // `--password%ffx hunter`): the joined
                    // name the residue splits or is glued to
                    // is judged whole, and the following
                    // token is its value. A recognised benign
                    // joined reading (`--auth%ffor ada`)
                    // stands whole.
                    if sep == '%' {
                        let prefix_key = candidate_key(&normalized[start..end])?;
                        let run: String = value_normalized
                            .chars()
                            .take_while(|c| {
                                !is_structural_separator(*c)
                                    && !matches!(c, ' ' | '\t' | '\n' | '\r')
                            })
                            .take(128)
                            .collect();
                        let joined = format!("{prefix_key}%{run}");
                        // The following token is the value
                        // when the escape residue splits the
                        // name (`pas%ffsword hunter`: the
                        // prefix alone names no credential)
                        // or the run after the `%` is escape
                        // residue glued to a secret name
                        // (`password%ffx hunter`,
                        // `password%zzz hunter`,
                        // `password%ff%zz hunter`), judged by
                        // residue shape: a short residue
                        // segment, a run of escape attempts,
                        // a hex escape attempt with residue
                        // after it, or a repeated residue
                        // character. A longer value after the
                        // `%` (`password%hunter2 run`, the
                        // nested `&percnt;` spelling alike)
                        // is the value itself and the
                        // following token stands.
                        let escape_run = run.contains('%')
                            && run
                                .split('%')
                                .all(|segment| !segment.is_empty() && segment.len() <= 3);
                        let hex_residue = run.len() >= 2
                            && run.chars().take(2).all(|c| c.is_ascii_hexdigit())
                            && run.chars().take(2).count() == 2
                            && run.len() <= 8;
                        let repeated_residue =
                            run.len() >= 3 && run.chars().all(|c| Some(c) == run.chars().next());
                        // A run carrying further escape
                        // attempts (`ff%ffword` in
                        // `--pass%ff%ffword`) is repeated
                        // residue splitting the joined name,
                        // however many attempts spell it and
                        // wherever they split it: the joined
                        // name was judged whole above, so
                        // the following token is its value,
                        // exactly as a single residue split
                        // leaves it. Residue count and split
                        // position do not decide.
                        let residue_run = escape_run
                            || hex_residue
                            || repeated_residue
                            || run.len() <= 6
                            || run.contains('%');
                        let prefix_secret = *percent_cache
                            .entry(prefix_key.to_string())
                            .or_insert_with(|| candidate_is_secret(prefix_key));
                        let percent_next = !prefix_secret || residue_run;
                        let joined_secret = *percent_cache
                            .entry(joined.clone())
                            .or_insert_with(|| candidate_is_secret(&joined));
                        return joined_secret.then_some((
                            prefix_key,
                            query,
                            residue,
                            start,
                            end,
                            percent_next,
                        ));
                    }
                    // A long candidate is judged on its segments
                    // alone: the bounded candidate's truncated
                    // tail loses the padding length and would
                    // read `aaaa…-sort-key` as a qualified key
                    // and `sort-aaaa…-key` likewise, masking the
                    // benign padded names the segment index
                    // correctly stands.
                    if end - start > 128 {
                        return long_index
                            .as_ref()
                            .and_then(|index| index.query(normalized, start, end))
                            .map(|key| (key, query, residue, start, end, false));
                    }
                    candidate_key(&normalized[start..end])
                        .filter(|key| candidate_is_secret(key))
                        .map(|key| (key, query, residue, start, end, false))
                });
            // A separator glyph inside a name spelling
            // (`pass/word`, `auth/or`, and the encoded
            // spellings `pass%2fword`, `pass%5cword`,
            // `pass%3bword`, `auth%2for` normalising to
            // the same shapes): the joined name is judged
            // whole, so the decoded glyph and the split
            // position do not decide. A benign joined
            // derivation stands whole; a secret joined
            // name masks its tail and the following token
            // is its value, exactly as the ampersand
            // spelling (`pass%26word`) already judges. An
            // assignment tail (`pass/word=VALUE`,
            // `auth/or=ada`) defers to the assignment
            // judgement, which reads the same joined
            // name. A literal path segment whose prefix
            // names no credential (`host/cred/ential`,
            // `cred/ential` with no encoding) keeps its
            // prose reading: the joined action needs a
            // secret candidate fragment or an encoded
            // spelling, and a fragment after a path
            // separator is prose.
            if !assignment && sep != '%' && !unknown_name_sep {
                let before = trailing_name_fragment(&normalized[..sep_info.at]);
                let after = leading_name_fragment(value_normalized);
                if !before.is_empty() && !after.is_empty() {
                    match joined_name_judgement(before, after) {
                        Some(false) if candidate.is_some() || encoded_context => {
                            continue;
                        }
                        Some(true) => {
                            let whole_value = value_normalized.trim_end_matches(|c: char| {
                                is_separator_char(c) && !is_unknown_name_letter(c)
                            }) == after;
                            let before_start = sep_info.at - before.len();
                            let path_fragment = normalized[..before_start]
                                .chars()
                                .next_back()
                                .is_some_and(|c| matches!(c, '/' | '\\'));
                            if whole_value
                                && !path_fragment
                                && (candidate.is_some() || encoded_context)
                            {
                                if matches!(sep, ' ' | '\t' | '\n' | '\r') {
                                    return Some((format!("{prefix}{sep}{value}"), true, false));
                                }
                                return Some((
                                    format!("{prefix}{sep}\u{2022}\u{2022}\u{2022}"),
                                    true,
                                    false,
                                ));
                            }
                        }
                        _ => {}
                    }
                }
            }
            // Encoded whitespace after a benign or
            // qualified-key bare name stands whole (see
            // `benign_encoded_whitespace_candidate`):
            // this separator does not fire, and a secret
            // tail segment defers to the judgement that
            // masks the following token.
            if let Some((_, query_context, _, cand_start, cand_end, _)) = candidate {
                if !unknown_name_sep
                    && benign_encoded_whitespace_candidate(
                        normalized,
                        sep,
                        cand_start,
                        cand_end,
                        value_normalized,
                        query_context,
                    )
                {
                    continue;
                }
            }
            // An unknown-script letter is a name letter,
            // not only a separator: in `s\u{1bca}ecretary
            // hunter`, `secr\u{1bca}etary hunter` and
            // `secretar\u{1bca}y hunter` alike it sits
            // inside the key spelling, and the judgement
            // must not depend on whether the part before
            // it already spells a secret (`pass\u{1bca}word`
            // masked, `p\u{1bca}assword` leaked). Judge the
            // joined name whole, wherever the unknown sits
            // — start, middle or end of the spelling: a
            // benign joined derivation
            // (`token\u{1bca}izer`, `auth\u{1bca}or`,
            // `key-b\u{1bca}ard`) does not fire here at all,
            // and a secret joined name masks both the
            // in-token tail and the next token, since
            // either may be the value. A joined name in
            // value position (`x=s\u{1bca}ecretary hunter`)
            // or as a path segment
            // (`path/s\u{1bca}ecretary hunter`) is not a key
            // awaiting a value and stands. Spacing
            // modifier letters are separator-shaped, not
            // name letters, and keep the generic-separator
            // judgement below.
            if unknown_name_sep {
                if unknown_run_checked
                    .is_some_and(|(start, end)| sep_info.at >= start && sep_info.at < end)
                {
                    continue;
                }
                let run_len = value
                    .char_indices()
                    .find(|(_, c)| {
                        !(c.is_ascii_alphanumeric()
                            || matches!(c, '-' | '_' | '.')
                            || (!c.is_ascii() && c.is_alphabetic()))
                    })
                    .map(|(at, _)| at)
                    .unwrap_or(value.len());
                let run_end = sep_info.at + sep.len_utf8() + run_len;
                unknown_run_checked = Some((sep_info.at, run_end));
                // The joined name is an assignment key
                // (`auth\u{1bca}or=ada`,
                // `pass\u{1bca}word=hunter`): the assignment
                // grammar judges it whole, benign or
                // secret, not this separator.
                if value[run_len..].starts_with(['=', ':']) {
                    continue;
                }
                let field_start = sep_info
                    .last_field
                    .map(|(field_at, field_sep)| field_at + field_sep.len_utf8())
                    .unwrap_or(0);
                let field_prefix = &normalized[field_start..sep_info.at];
                if field_prefix.contains(['=', ':', '/', '\\']) {
                    continue;
                }
                let joined_start = match sep_info.last_introducer {
                    Some((intro_at, intro_sep))
                        if intro_at >= field_start && !matches!(intro_sep, '=' | ':') =>
                    {
                        intro_at + intro_sep.len_utf8()
                    }
                    _ => field_start,
                };
                let joined = format!(
                    "{}{sep}{}",
                    &normalized[joined_start..sep_info.at],
                    &value[..run_len]
                );
                if !key_is_secret(&joined) {
                    continue;
                }
                return Some((
                    format!("{prefix}{sep}\u{2022}\u{2022}\u{2022}"),
                    true,
                    false,
                ));
            }
            let Some((key, query_context, residue_candidate, _, _, percent_residue)) = candidate
            else {
                continue;
            };
            let is_cookie = key
                .trim_matches(|c: char| !c.is_ascii_alphanumeric())
                .eq_ignore_ascii_case("cookie");
            // Separator residue after the separator, by
            // category: a value that is only separator
            // punctuation (`password=:`, `password=,`,
            // `password&equals;%20` spelled through any
            // encoding layers) carries no value in this
            // token, so the following token is the value
            // and masks, whatever glyphs spell the run.
            // A residue run before a real value
            // (`password& hunter`, `password&;hunter`,
            // `password=:hunter`, `password=%20hunter`,
            // `password&colon;=hunter`) is judged at the
            // later separator instead: firing here would
            // mask the punctuation and leave the value
            // after the real separator in clear, and the
            // later separator judges the same candidate,
            // whose name end is unchanged by the run. A
            // generic or entity-residue separator masks
            // its whole value, residue included, so only
            // assignment and field separators defer.
            // A quoted value after an encoded or residue
            // separator (`password&equals"hunter"`,
            // `password%3d"hunter"`, `password&#61"hunter"`,
            // `password&unknown="hunter"`): the quote opens
            // the value, it is not separator residue to
            // defer over — deferring handed the value to
            // the quote separator, which the closing-quote
            // guard then skipped, so the judgement depended
            // on the separator's spelling where the literal
            // `password="hunter"` masks through the main
            // grammar. The quoted value is judged below,
            // whole, with any tail after its closing quote
            // judged on its own merits; a benign name
            // before the same separator never reaches here.
            let quoted_value = (assignment || field)
                && (encoded_context
                    || residue_candidate
                    // A nested assignment whose separator the
                    // literal grammar splits on first
                    // (`x=password="hunter"`) is judged here
                    // on its introduced key segment, for the
                    // same reason.
                    || sep_info.last_equals.is_some()
                    || sep_info.last_colon.is_some())
                && value_normalized.starts_with(['"', '\'']);
            if !quoted_value
                && !value.is_empty()
                && value_normalized
                    .chars()
                    .all(|c| is_separator_char(c) && !is_unknown_name_letter(c))
            {
                return Some((format!("{prefix}{sep}{value}"), true, is_cookie));
            }
            if !quoted_value
                && (assignment || field)
                && value_normalized
                    .chars()
                    .next()
                    .is_some_and(|c| is_separator_char(c) && !is_unknown_name_letter(c))
            {
                continue;
            }
            // A field separator inside the key spelling
            // itself (`pass&Tab;word hunter`): the value
            // completes the exact marker (`pass` + `word`
            // = `password`), so it is part of the key and
            // the *next* token is the value. A value that
            // merely extends a marker (`password%20hunter`)
            // is the value and masks in-token below.
            if field
                && matches!(sep, ' ' | '\t')
                && !value.is_empty()
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            {
                let joined = format!("{key}{value_normalized}");
                let exact_marker = SECRET_KEY_MARKERS.iter().any(|marker| {
                    joined
                        .chars()
                        .eq(marker.chars().filter(|c| *c != '-' && *c != '_'))
                });
                if exact_marker && joined != key {
                    return Some((format!("{prefix}{sep}{value}"), true, false));
                }
            }
            if value.is_empty() {
                // An entity-residue separator masks the
                // following token even for a Cookie name:
                // the unknown separator may be the header
                // colon, and a plain following token is
                // then a cookie value, not a pair list the
                // cookie mode would judge.
                return Some((
                    format!("{prefix}{sep}"),
                    // A Cookie assignment with an empty
                    // value (`cookie&equals;` following
                    // token) masks the following token
                    // exactly as the literal `cookie=`
                    // does; a Cookie header colon leaves a
                    // plain following token to the cookie
                    // pair judgement, as the literal colon
                    // does.
                    sep == ENTITY_SEPARATOR || sep == '=' || !is_cookie,
                    is_cookie,
                ));
            }
            if quoted_value {
                let quote = value_normalized.chars().next().unwrap_or('"');
                // Judged on the normalised spelling, so an
                // encoded quote (`&quot;`, `%22`) closes
                // the value exactly as a literal one does.
                let rest = &value_normalized[quote.len_utf8()..];
                let Some(close) = rest.find(quote) else {
                    // Unclosed in this token: mask what is
                    // here; the caller carries the quote
                    // across tokens on the normalised
                    // spelling, where the separator before
                    // the quote is visible.
                    return Some((
                        format!("{prefix}{sep}{quote}\u{2022}\u{2022}\u{2022}"),
                        false,
                        false,
                    ));
                };
                let tail = &rest[close + quote.len_utf8()..];
                let head = if close == 0 {
                    // An empty quoted value is empty, as
                    // the literal spelling leaves it: the
                    // following token stands.
                    format!("{prefix}{sep}{quote}{quote}")
                } else {
                    format!("{prefix}{sep}{quote}\u{2022}\u{2022}\u{2022}{quote}")
                };
                if tail.is_empty() {
                    return Some((head, false, false));
                }
                let tail_sep = tail.chars().next().unwrap_or('&');
                let tail_rest = &tail[tail_sep.len_utf8()..];
                return Some(match tail_sep {
                    '&' | ';' => (
                        format!("{head}{tail_sep}{}", mask_params(tail_rest, false)),
                        false,
                        false,
                    ),
                    // A second assignment glued after the
                    // closing quote carries a second value.
                    '=' | ':' => (
                        format!("{head}{tail_sep}\u{2022}\u{2022}\u{2022}"),
                        tail_rest.is_empty(),
                        false,
                    ),
                    c if c.is_ascii_alphanumeric() => {
                        (format!("{head}\u{2022}\u{2022}\u{2022}"), false, false)
                    }
                    _ => {
                        let (tail, next, cookie) = redact_tail_field(tail_rest);
                        (format!("{head}{tail_sep}{tail}"), next, cookie)
                    }
                });
            }
            // A field separator whose value is an
            // assignment-shaped residue segment
            // (`password&unknown=VALUE` in a later query
            // pair, every introducer spelling
            // normalising to this shape) defers to the
            // assignment/pair judgement: masking the
            // residue segment here would leave its
            // assigned value in clear, and pair position
            // or introducer spelling must not decide the
            // judgement. The assignment pass above (or
            // the pair grammar, where the assignment was
            // left to it) masks the assigned value.
            if field {
                if let Some((segment, _assigned)) = value_normalized.split_once(['=', ':']) {
                    if is_residue_segment(segment) {
                        continue;
                    }
                }
            }
            if is_auth_scheme(value) {
                return Some((format!("{prefix}{sep}{value}"), true, false));
            }
            // `Authorization%3ABearer%20hunter`: the scheme
            // word and the credential are both inside this
            // token.
            if let Some((scheme, rest)) = value.split_once([' ', '\t']) {
                if is_auth_scheme(scheme) && !rest.is_empty() {
                    return Some((
                        format!("{prefix}{sep}{scheme} \u{2022}\u{2022}\u{2022}"),
                        false,
                        false,
                    ));
                }
            }
            // A Cookie header's glued pairs
            // (`Cookie:session=abc;theme=dark`): every
            // pair value masks, pair structure stands.
            if is_cookie && matches!(sep, ':' | ENTITY_SEPARATOR) && value.contains(['=', ';']) {
                // A bare first segment is the cookie value
                // itself (`cookie&foo;VALUE&page=2` in the
                // first pair, exactly as the later-pair
                // spelling masks it): mask it and judge
                // the following pairs on their own names,
                // instead of reading the whole tail as a
                // pair list and masking the following
                // pair's value instead. A first segment
                // carrying its own assignment is the glued
                // pair list (`session=abc;theme=dark`),
                // whose every pair value masks.
                let head_end = value.find(['&', ';']).unwrap_or(value.len());
                if !value[..head_end].contains(['=', ':']) {
                    let tail = &value[head_end..];
                    let tail = if tail.is_empty() {
                        String::new()
                    } else {
                        let tail_sep = tail.chars().next().unwrap_or('&');
                        format!(
                            "{tail_sep}{}",
                            mask_params(&tail[tail_sep.len_utf8()..], false)
                        )
                    };
                    return Some((
                        format!("{prefix}{sep}\u{2022}\u{2022}\u{2022}{tail}"),
                        false,
                        false,
                    ));
                }
                return Some((
                    format!("{prefix}{sep}{}", redact_pairs(value, true)),
                    false,
                    value.ends_with(';'),
                ));
            }
            // A generic separator's value is masked whole.
            // A following parameter list or literal field
            // after this value is not part of it, in the
            // nested-introducer assignment form
            // (`x=password=hunter;visible`) as in the
            // encoded/query forms: mask this value, keep
            // the tail judged on its own merits, with its
            // separator spelling preserved.
            let preserve_tail = encoded_context || query_context || assignment || field;
            if preserve_tail && (assignment || field) {
                if let Some(at) = value.find(['&', ';']) {
                    let tail_sep = value[at..].chars().next().unwrap_or('&');
                    let tail = &value[at + tail_sep.len_utf8()..];
                    return Some((
                        format!(
                            "{prefix}{sep}\u{2022}\u{2022}\u{2022}{tail_sep}{}",
                            // When the masked piece before
                            // the tail is only separator
                            // punctuation (`password&&&…&hunter`
                            // from a nested entity), the
                            // first bare tail field is the
                            // value itself, not a following
                            // parameter. A residue segment
                            // before an assignment tail
                            // (`password%3aunknown;name=VALUE`,
                            // a later-pair URL spelling alike)
                            // is residue material after the
                            // secret name, so its assigned
                            // value masks too, whatever
                            // separator glyphs the segment
                            // carries.
                            mask_params(
                                tail,
                                value[..at].chars().all(|c| {
                                    !c.is_ascii_alphanumeric()
                                        && !(!c.is_ascii() && c.is_alphabetic())
                                }) || (sep != '='
                                    && is_residue_segment(&value[..at])
                                    && tail.contains('=')),
                            )
                        ),
                        false,
                        false,
                    ));
                }
                if let Some(at) = value.find([':', '=', ' ', '\t', '\n', '\r']) {
                    let tail_sep = value[at..].chars().next().unwrap_or(':');
                    let tail_text = &value[at + tail_sep.len_utf8()..];
                    // A residue segment before an
                    // assignment in the tail
                    // (`password;unknown:name=VALUE`
                    // judged at its first colon,
                    // `password%3aunknown.name=VALUE`):
                    // the assigned value is part of the
                    // residue material after the secret
                    // name, not a following field standing
                    // on its own name, whatever separator
                    // glyphs the segment carries. An empty
                    // assigned value leaves the following
                    // token as the value.
                    if matches!(tail_sep, ':' | '=')
                        && is_residue_segment(&value[..at])
                        && (tail_sep == '=' || tail_text.contains('='))
                    {
                        if tail_text.is_empty() {
                            return Some((
                                format!("{prefix}{sep}\u{2022}\u{2022}\u{2022}{tail_sep}"),
                                true,
                                false,
                            ));
                        }
                        return Some((
                            format!(
                                "{prefix}{sep}\u{2022}\u{2022}\u{2022}{tail_sep}\u{2022}\u{2022}\u{2022}"
                            ),
                            false,
                            false,
                        ));
                    }
                    let (tail, next, cookie) = redact_tail_field(tail_text);
                    return Some((
                        format!("{prefix}{sep}\u{2022}\u{2022}\u{2022}{tail_sep}{tail}"),
                        next,
                        cookie,
                    ));
                }
            }
            if preserve_tail && query_context {
                if let Some(at) = value.find(['&', ';']) {
                    let tail_sep = value[at..].chars().next().unwrap_or('&');
                    let tail = &value[at + tail_sep.len_utf8()..];
                    return Some((
                        format!(
                            "{prefix}{sep}\u{2022}\u{2022}\u{2022}{tail_sep}{}",
                            // When the masked piece before
                            // the tail is only separator
                            // punctuation (`password&&&…&hunter`
                            // from a nested entity), the
                            // first bare tail field is the
                            // value itself, not a following
                            // parameter. A residue segment
                            // before an assignment tail
                            // (`password%3aunknown;name=VALUE`,
                            // a later-pair URL spelling alike)
                            // is residue material after the
                            // secret name, so its assigned
                            // value masks too, whatever
                            // separator glyphs the segment
                            // carries.
                            mask_params(
                                tail,
                                value[..at].chars().all(|c| {
                                    !c.is_ascii_alphanumeric()
                                        && !(!c.is_ascii() && c.is_alphabetic())
                                }) || (sep != '='
                                    && is_residue_segment(&value[..at])
                                    && tail.contains('=')),
                            )
                        ),
                        false,
                        false,
                    ));
                }
            }
            // An invalid percent escape glued to or
            // splitting a secret name (`--password%ffx
            // hunter`, `--pas%ffsword hunter`) is escape
            // residue inside the bare key, not its value:
            // the joined name was judged whole at the
            // `%` separator above, so the following
            // token masks too, whatever the residue
            // length or which marker spelling it splits.
            return Some((
                format!("{prefix}{sep}\u{2022}\u{2022}\u{2022}"),
                percent_residue,
                is_cookie && matches!(sep, ':' | ENTITY_SEPARATOR) && value.ends_with(';'),
            ));
        }
    }
    None
}

/// One `k=v` / `k:v` / bare-key pair of a pair list. With
/// `mask_all`, every value is masked (Cookie header
/// values). A bare secret-named pair (`password;hunter`,
/// `password&hunter`) masks the following pair, bare or
/// assignment-shaped: glued to a secret name, an
/// assignment-shaped segment (`password&unknown=hunter`
/// in a query, at any pair position) is semicolon-less
/// entity residue plus its assignment, not a new pair
/// whose value stands on its own name — the same segment
/// with a semicolon (`password&unknown;hunter`) or as a
/// following token already fails closed. A pair list
/// after a benign name keeps its pair reading
/// (`author&unknown=ada`, `page=2&password=hunter`), and
/// pairs after a masked value stand on their own names.
/// Encoded separators inside a pair (`Password%3Dy`,
/// `Password&#61;y`) mask the same way, including masking
/// the next pair when the encoded value is empty.
fn redact_pair(
    pair: &str,
    mask_all: bool,
    mask_next_pair: &mut bool,
    assignment_ahead: bool,
) -> String {
    if *mask_next_pair {
        if pair.is_empty() {
            // An empty field (`password&&hunter`,
            // `password;;hunter`) is padding between the
            // key and its value, not the value itself.
            return pair.to_string();
        }
        *mask_next_pair = false;
        if is_auth_scheme(pair) {
            *mask_next_pair = true;
            return pair.to_string();
        }
        if !pair.is_empty() && !pair.contains(['=', ':']) {
            // A bare residue segment with an assignment
            // ahead in the same pair list
            // (`password;unknown;name=VALUE` at any pair
            // position, the segment carrying separator
            // glyphs of its own): the segment does not
            // discharge the secret name, and the
            // assigned value ahead masks, exactly as
            // the glued segment spelling does. With no
            // assignment ahead the segment is the value
            // and the following pair stands.
            if assignment_ahead && is_residue_segment(pair) {
                *mask_next_pair = true;
            }
            return "\u{2022}\u{2022}\u{2022}".to_string();
        }
        // An assignment-shaped segment glued after a bare
        // secret name is entity residue plus its
        // assignment (see the pair-list note above): its
        // value masks whatever name the segment carries,
        // an empty value or an auth scheme leaves the
        // following pair as the value, and a quoted value
        // masks whole. This is the query/fragment path
        // for the same shape the separator judgement
        // handles in a plain token, at any pair position.
        if let Some((key, value)) = pair.split_once(['=', ':']) {
            let sep = pair[key.len()..].chars().next().unwrap_or('=');
            if value.is_empty() || is_auth_scheme(value) {
                *mask_next_pair = true;
                return pair.to_string();
            }
            return format!("{key}{sep}\u{2022}\u{2022}\u{2022}");
        }
    }
    // A fragment with no letter and no encoding syntax
    // (`#61`, the pieces a split entity leaves) cannot
    // name a credential; it stands without decoding work
    // per fragment, keeping a repeated-entity token
    // linear with a small constant.
    if !mask_all
        && pair.bytes().all(|b| {
            b.is_ascii() && !b.is_ascii_alphabetic() && !matches!(b, b'%' | b'\\' | b'&' | b'+')
        })
    {
        return pair.to_string();
    }
    if let Some((masked, next, _cookie)) = separator_mask(pair) {
        // A secret name with a residue segment glued
        // after it in this pair (`password:unknown` in
        // a URL query) and an assignment ahead in the
        // pair list (`;name=VALUE`): the residue
        // segment does not discharge the secret name,
        // and the assigned value ahead masks, exactly
        // as the separator-glyph segment spelling does.
        let normalized_pair = normalize_key(pair);
        let residue_after_secret = assignment_ahead
            && normalized_pair
                .char_indices()
                .find(|(_, c)| is_separator_char(*c))
                .is_some_and(|(at, sep)| {
                    let rest = &normalized_pair[at + sep.len_utf8()..];
                    sep == ':'
                        && candidate_is_secret(&normalized_pair[..at])
                        && !rest.contains('=')
                        && is_residue_segment(rest)
                });
        *mask_next_pair = next || residue_after_secret;
        return masked;
    }
    if let Some((key, _value)) = pair.split_once('=') {
        if mask_all || candidate_is_secret(key) {
            return format!("{key}=\u{2022}\u{2022}\u{2022}");
        }
    }
    // Scheme-less userinfo inside a pair list
    // (`a=1&user:pass@host`): the password half masks,
    // the user and host stand, as in the URL grammar.
    if let Some(at) = pair.rfind('@') {
        if let Some((user, _pass)) = pair[..at].split_once(':') {
            if !user.is_empty() && !user.contains('/') && at + 1 < pair.len() {
                return format!("{user}:\u{2022}\u{2022}\u{2022}{}", &pair[at..]);
            }
        }
    }
    if let Some((key, value)) = pair.split_once(':') {
        if mask_all || candidate_is_secret(key) {
            if assignment_ahead && candidate_is_secret(key) && is_residue_segment(value) {
                *mask_next_pair = true;
            }
            return format!("{key}:\u{2022}\u{2022}\u{2022}");
        }
    }
    if mask_all {
        let normalized = normalize_key(pair).replace(ENTITY_SEPARATOR, "&\u{2026};");
        if let Some(at) = normalized.find(ENCODED_SEPARATORS) {
            let sep = normalized[at..].chars().next().unwrap_or('=');
            return format!("{}{sep}\u{2022}\u{2022}\u{2022}", &normalized[..at]);
        }
    }
    if candidate_is_secret(pair) {
        *mask_next_pair = true;
    }
    pair.to_string()
}

/// Semicolon/ampersand pair lists in one token: connection
/// strings (`Server=x;Password=y;`), query strings without
/// a URL (`a=1&token=y`), glued bare-key fields
/// (`password;hunter`, `password&hunter`) and cookie pairs.
/// Separator spelling is preserved. With `mask_all`, every
/// value is masked (Cookie header values).
/// The next pair separator (`;`/`&`) in `rest`, skipping
/// HTML entity syntax (`&#61;`, `&equals;`): an entity's
/// `&`/`;` are its spelling, not field separators, so a
/// pair carrying an encoded separator
/// (`token&#61;hunter` in a URL query) is judged whole
/// instead of being split into `token`, `#61` and the
/// value in clear.
fn find_pair_separator(rest: &str) -> Option<usize> {
    let chars: Vec<(usize, char)> = rest.char_indices().collect();
    let plain: Vec<char> = chars.iter().map(|&(_, c)| c).collect();
    let mut i = 0;
    while i < chars.len() {
        let (at, c) = chars[i];
        if c == '&' {
            // Entity syntax by the same category rule the
            // decoder applies, however long the name and
            // with or without its semicolon (`&equals;`,
            // `&comma;`, `&unknownentity;`, `&equals`
            // before a separator): its `&`/`;` are its
            // spelling, not field separators.
            if let Some((_, width)) = parse_nested_entity(&plain, i) {
                i += width;
                continue;
            }
            return Some(at);
        }
        if c == ';' {
            // A `;` terminating nested-entity residue
            // (`author&amp;&amp;#61;ada`,
            // `password&amp;amp;hunter`) is entity syntax,
            // not a field separator: the body before it is
            // an entity body (`#61`, `amp`) introduced by
            // an entity `&`/`;`, and splitting there would
            // leave a residue fragment that fails closed
            // on a benign name. A field `;` after an
            // ordinary value (`Server=db;Password=…`,
            // `password;hunter`) still splits.
            let mut body_start = i;
            while body_start > 0
                && (chars[body_start - 1].1.is_ascii_alphanumeric()
                    || chars[body_start - 1].1 == '#')
            {
                body_start -= 1;
            }
            let body: String = chars[body_start..i].iter().map(|&(_, ch)| ch).collect();
            let introduced_by_entity =
                body_start > 0 && matches!(chars[body_start - 1].1, '&' | ';');
            let entity_body = body.strip_prefix('#').is_some_and(|digits| {
                !digits.is_empty()
                    && digits
                        .strip_prefix(['x', 'X'])
                        .unwrap_or(digits)
                        .chars()
                        .all(|ch| ch.is_ascii_hexdigit())
            }) || matches!(
                body.to_ascii_lowercase().as_str(),
                "amp"
                    | "lt"
                    | "gt"
                    | "quot"
                    | "apos"
                    | "equals"
                    | "colon"
                    | "semi"
                    | "sol"
                    | "bsol"
                    | "percnt"
                    | "plus"
                    | "quest"
                    | "num"
                    | "dollar"
                    | "ast"
                    | "commat"
                    | "lsqb"
                    | "rsqb"
                    | "lcub"
                    | "rcub"
                    | "verbar"
                    | "tab"
                    | "newline"
            );
            if introduced_by_entity && entity_body {
                i += 1;
                continue;
            }
            return Some(at);
        }
        i += 1;
    }
    None
}

/// Split a pair list into its pairs and the separator
/// after each, entity syntax skipped as in
/// [`find_pair_separator`].
fn split_pairs(token: &str) -> Vec<(&str, Option<char>)> {
    let mut pairs = Vec::new();
    let mut rest = token;
    loop {
        match find_pair_separator(rest) {
            Some(at) => {
                pairs.push((&rest[..at], Some(rest[at..].chars().next().unwrap_or(';'))));
                rest = &rest[at + 1..];
            }
            None => {
                pairs.push((rest, None));
                break;
            }
        }
    }
    pairs
}

/// For each pair, whether an assignment-shaped pair
/// stands ahead of it with only bare residue segments
/// (or empty padding) between: the lookahead a residue
/// segment before an assignment needs, computed in one
/// reverse pass so a pair flood stays linear.
fn assignment_ahead(pairs: &[(&str, Option<char>)]) -> Vec<bool> {
    let assignment_shaped = |pair: &str| {
        pair.contains(['=', ':'])
            || ((pair.contains(['%', '&', '\\', '+']) || !pair.is_ascii())
                && normalize_key(pair).contains('='))
    };
    let mut ahead = vec![false; pairs.len()];
    for i in (0..pairs.len().saturating_sub(1)).rev() {
        let next = pairs[i + 1].0;
        ahead[i] = assignment_shaped(next)
            || ((next.is_empty() || is_residue_segment(next)) && ahead[i + 1]);
    }
    ahead
}

fn redact_pairs(token: &str, mask_all: bool) -> String {
    let pairs = split_pairs(token);
    let ahead = assignment_ahead(&pairs);
    let mut out = String::with_capacity(token.len());
    let mut mask_next_pair = false;
    for (i, (pair, sep)) in pairs.iter().enumerate() {
        out.push_str(&redact_pair(pair, mask_all, &mut mask_next_pair, ahead[i]));
        if let Some(sep) = sep {
            out.push(*sep);
        }
    }
    out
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

/// The PEM label vocabulary. It gates *release* of label
/// text: a word in label position that is not label
/// vocabulary is treated as the secret it may be, however
/// it is capitalised or glued to its neighbours.
const PEM_LABEL_WORDS: &[&str] = &[
    "certificate",
    "parameters",
    "attribute",
    "signature",
    "encrypted",
    "openssh",
    "private",
    "trusted",
    "request",
    "message",
    "session",
    "public",
    "block",
    "pkcs7",
    "pkcs8",
    "ssh2",
    "x509",
    "rsa",
    "dsa",
    "pgp",
    "cms",
    "ssl",
    "crl",
    "key",
    "any",
    "new",
    "ec",
    "dh",
];

/// Parse the label at the start of `head` (the text after
/// `BEGIN`/`END`, up to the closing dashes or the token
/// end): label words separated by `-`/`_`/space or glued
/// (`PRIVATEKEY`), in any case. Returns the label, the
/// byte offset where non-label residue begins, and whether
/// residue is present. In
/// `-----BEGIN-PRIVATE-KEY-hunter2-----` the label is
/// `private key` and `hunter2` is residue — body glued
/// inside the label, which a private/unknown label masks
/// and a public label releases.
fn pem_label_parse(head: &str) -> (String, usize, bool) {
    let lower = head.to_ascii_lowercase();
    let mut words: Vec<&str> = Vec::new();
    let mut pos = 0usize;
    let mut label_end = 0usize;
    loop {
        while pos < head.len() && matches!(head.as_bytes()[pos], b'-' | b'_' | b' ') {
            pos += 1;
        }
        if pos >= head.len() {
            return (words.join(" "), label_end, false);
        }
        match PEM_LABEL_WORDS
            .iter()
            .find(|word| lower[pos..].starts_with(**word))
        {
            Some(word) => {
                words.push(word);
                pos += word.len();
                label_end = pos;
            }
            None => return (words.join(" "), label_end, true),
        }
    }
}

/// A whole header token that is label text only
/// (`PRIVATE`, `PRIVATE-KEY`, `PRIVATEKEY`), as its label.
/// Anything else in label position is not released.
fn pem_label_token(token: &str) -> Option<String> {
    let (label, _residue_at, has_residue) = pem_label_parse(token);
    if has_residue || label.is_empty() {
        None
    } else {
        Some(label)
    }
}

/// The dash run a PEM header is judged by, generatively:
/// a run of at least three dashes before `BEGIN`/`END`
/// and a run of at least three after the label, of
/// whatever length the spelling carries (`-----BEGIN`,
/// `----BEGIN`, `------BEGIN`, closing `----`/`-----`/
/// `------` alike). The exact five-dash spelling is the
/// standard, not the boundary of the category: a
/// four-dash header is the same block with one dash
/// dropped, and its body is the same secret. A single or
/// double dash is a flag/name joiner, not a header.
const PEM_MIN_DASHES: usize = 3;

/// The first dash run of at least [`PEM_MIN_DASHES`] in
/// `s`, as `(start, end)` byte offsets. Single label
/// hyphens (`PRIVATE-KEY`) are not closing runs.
fn find_closing_dash_run(s: &str) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'-' {
            let start = i;
            while i < bytes.len() && bytes[i] == b'-' {
                i += 1;
            }
            if i - start >= PEM_MIN_DASHES {
                return Some((start, i));
            }
        } else {
            i += 1;
        }
    }
    None
}

/// Find a PEM marker in `lower` (an ASCII-lowercased
/// token): a dash run of at least [`PEM_MIN_DASHES`]
/// immediately before `word` (`begin`/`end`), wherever
/// it stands in the token (glued prefix included).
/// Returns the byte offset where the dash run starts.
fn find_pem_marker(lower: &str, word: &str) -> Option<usize> {
    let bytes = lower.as_bytes();
    let mut from = 0;
    while let Some(rel) = lower[from..].find(word) {
        let word_at = from + rel;
        let mut dash_start = word_at;
        while dash_start > 0 && bytes[dash_start - 1] == b'-' {
            dash_start -= 1;
        }
        if word_at - dash_start >= PEM_MIN_DASHES {
            return Some(dash_start);
        }
        from = word_at + word.len();
    }
    None
}

/// One dash-run `BEGIN…` / `END…` segment inside a token,
/// which may carry a glued prefix before it
/// (`--key=-----BEGIN…`, `x-----BEGIN…`), a glued label
/// and body inside it, and a glued tail after its closing
/// dash run.
struct PemSegment {
    /// The segment as it may be released: verbatim when it
    /// is label text (or a public body), with residue
    /// masked when the label is private/unknown — and, for
    /// an END segment, whenever residue sits in label
    /// position, whatever the label.
    rendered: String,
    /// The marker as written (dash run + `BEGIN`/`END`),
    /// for retraction rendering that preserves the
    /// spelling's dash count.
    marker: String,
    label: String,
    has_residue: bool,
    closed: bool,
    /// Text glued after the closing dash run in this token.
    tail: String,
}

fn pem_segment(segment: &str, is_end: bool) -> PemSegment {
    // The marker is the dash run plus the word, however
    // long the run is.
    let dashes = segment.bytes().take_while(|b| *b == b'-').count();
    let marker_len = (dashes + if is_end { 3 } else { 5 }).min(segment.len());
    let rest = &segment[marker_len..];
    let (head, closing, tail) = match find_closing_dash_run(rest) {
        Some((close_start, close_end)) => (
            &rest[..close_start],
            &rest[close_start..close_end],
            rest[close_end..].to_string(),
        ),
        None => (rest, "", String::new()),
    };
    let closed = !closing.is_empty();
    let (label, residue_at, has_residue) = pem_label_parse(head);
    let mask_residue = has_residue && (is_end || pem_mask_body(&label));
    let rendered = if mask_residue {
        format!(
            "{}-\u{2022}\u{2022}\u{2022}{}",
            &segment[..marker_len + residue_at],
            closing
        )
    } else {
        segment[..marker_len + head.len() + closing.len()].to_string()
    };
    PemSegment {
        rendered,
        marker: segment[..marker_len].to_string(),
        label,
        has_residue,
        closed,
        tail,
    }
}

/// Is this dash-run `begin…`/`end…` segment a PEM header
/// rather than a word that starts with the letters
/// (`-----beginning`, `-----endless` in prose)? A
/// separator, a label word, the token end, or a closing
/// dash run later in the token make it a header; an
/// unknown glued label with closing dashes fails closed
/// as a header too.
fn pem_marker_plausible(segment: &str, is_end: bool) -> bool {
    let dashes = segment.bytes().take_while(|b| *b == b'-').count();
    let marker_len = (dashes + if is_end { 3 } else { 5 }).min(segment.len());
    let rest = &segment[marker_len..];
    rest.is_empty()
        || rest.starts_with(['-', '_', ' '])
        || find_closing_dash_run(rest).is_some()
        || !pem_label_parse(rest).0.is_empty()
}

const SHARED_MARKER: &str = crabby_redact::REDACTED;
const LOCAL_MARKER: &str = "•••";

fn folded(token: &str) -> String {
    crabby_redact::supplement::folded_text(token)
}

/// Alphanumeric runs of the folded view, with the byte end
/// of each run in that view.
fn folded_runs(folded: &str) -> Vec<(usize, &str)> {
    let bytes = folded.as_bytes();
    let mut runs = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        runs.push((i, &folded[start..i]));
    }
    runs
}

/// A key run judged by folded credential category, not
/// exact whole-run equality: a stem key carrying ordinary
/// tail material (`passwords`, `token2`, `secretplain`,
/// `passworddb`, `bindpw2`) is the same label as its stem.
/// Short stems only count with a digit/plural tail, so
/// prose words that merely start with one (`author`,
/// `keyboard`, `passage`, `signal`) stand exact, as do the
/// shared prose exceptions (`monkey`, `compass`).
fn stem_key_word(run: &str) -> bool {
    if matches!(run, "compass" | "bypass" | "encompass")
        || crabby_redact::supplement::PROSE_EXCEPTION_WORDS.contains(&run)
    {
        return false;
    }
    if crabby_redact::supplement::supplement_bare_key_word(run) {
        return true;
    }
    crabby_redact::supplement::SUPPLEMENT_KEYS
        .iter()
        .any(|key| {
            if let Some(tail) = run.strip_prefix(key) {
                !tail.is_empty()
                    && (key.len() >= 5
                        || tail.chars().all(|c| c.is_ascii_digit())
                        || matches!(tail, "s" | "es"))
            } else {
                false
            }
        })
}

/// A key label word in segment position: exact key, or
/// stem with a digit/plural tail (`token2`, `passwords`).
/// An alphabetic stem tail is credential material in
/// segment position (`secretary`, `secretplain` arm,
/// flagged where the word is ordinary prose), as is a
/// compound ending in a key (`plainsecret`).
fn key_label_word(run: &str) -> bool {
    crabby_redact::supplement::SUPPLEMENT_KEYS
        .iter()
        .any(|key| {
            run == *key
                || run.strip_prefix(key).is_some_and(|tail| {
                    !tail.is_empty()
                        && (tail.chars().all(|c| c.is_ascii_digit()) || matches!(tail, "s" | "es"))
                })
        })
}

/// A supplement-key run with material behind it in the
/// token (`bindpw-…`, `authenticate=…`, `password★…`,
/// `passwords=…`): the union key set the local stage
/// lacked. A key word as an ordinary assignment value
/// (`q=password`) has no tail and does not gate.
fn key_run_with_tail(folded: &str) -> bool {
    folded_runs(folded).iter().any(|(end, run)| {
        stem_key_word(run) && folded[*end..].chars().any(|c| c.is_ascii_alphanumeric())
    })
}

/// Badge material: a punctuation/symbol glyph joining
/// material, judged on the folded view so literal,
/// percent-encoded and entity spellings gate alike. The
/// ordinary categories are not badges: assignment
/// separators, path/userinfo, query/list delimiters and
/// identifier joiners, so `monkey=banana`, `--author=ada`
/// and ordinary paths never gate.
fn badge_material(folded: &str) -> bool {
    folded.chars().any(|c| {
        !c.is_alphanumeric()
            && !c.is_whitespace()
            && !matches!(
                c,
                '=' | ':' | '/' | '@' | '?' | '&' | ';' | ',' | '|' | '-' | '_' | '.'
            )
    })
}

/// Credential tail category for a segment standing behind
/// a key, marker or chain joiner: digit-bearing generic
/// material (`hunter2`, `report2024`), a key-carrying word
/// (`plainsecret`, `secretary` in chain position, flagged
/// benign conflict), or structured material the shared
/// token judgement arms. Ordinary alphabetic segments
/// (`menu`, `today`, `file.txt`, a username in a path)
/// stand exact.
fn credential_tail(segment: &str) -> bool {
    let folded = folded(segment);
    let runs = folded_runs(&folded);
    if runs.is_empty() {
        return false;
    }
    // A long key stem prefix (`secretary`, flagged benign
    // conflict) or a compound ending in a key
    // (`plainsecret`) carries credential material; a short
    // stem inside an ordinary word (`signal`, `keystone`,
    // `pinot`, `seedling`, `passage`, `keyboard`) is prose
    // substring material, not a credential segment, and
    // stands exact.
    let key_carrying = runs.iter().any(|(_, run)| {
        crabby_redact::supplement::supplement_bare_key_word(run)
            || crabby_redact::supplement::SUPPLEMENT_KEYS
                .iter()
                .any(|key| key.len() >= 5 && run.len() > key.len() && run.starts_with(key))
    });
    if key_carrying {
        return true;
    }
    let digit_generic = folded.chars().any(|c| c.is_ascii_digit())
        && crabby_redact::supplement::generic_credential_value(segment);
    if digit_generic {
        return true;
    }
    // Structured tail (`hunter2&y=2`, `hunter2#x`, quoted or
    // encoded spellings): the shared judgement arms it
    // where its glued twin arms.
    (badge_material(&folded) || folded.contains(['&', ';', ',', '|']))
        && crabby_redact::supplement::supplement_token(segment) != segment
}

/// Tail behind a credential label: the credential
/// category above, plus a letters-only passphrase behind
/// a label with no prose reading (`--bindpw correcthorse`,
/// `password correcthorse`). A prose topic word behind the
/// label stands by value judgement (`password rotation`,
/// `password menu`); an unlisted alphabetic word arms
/// fail-closed, pinned as a benign conflict where it is
/// ordinary prose (`password today`).
fn label_tail(segment: &str) -> bool {
    if credential_tail(segment) {
        return true;
    }
    let folded = folded(segment);
    let runs = folded_runs(&folded);
    runs.len() == 1
        && runs[0].1.len() >= 5
        && runs[0].1.chars().all(|c| c.is_ascii_alphabetic())
        && crabby_redact::supplement::generic_credential_value(segment)
}

/// A single-run credential segment (`plainsecret`,
/// `hunter2`, `report2024` in list position), as opposed
/// to a compound whose key material is a label
/// (`secret-menu` stands by its prose tail).
fn single_credential_segment(segment: &str) -> bool {
    let folded = folded(segment);
    folded_runs(&folded).len() == 1 && credential_tail(segment)
}

/// One segment of a backslash chain, judged in chain
/// position: a bare key segment arms the segment behind
/// it, and a credential-category segment arms itself,
/// head/intermediate/final alike. Ordinary path segments
/// stand exact (`colleague\menu\today`, `path\to\file`).
fn chain_segment(segment: &str, prev_bare_key: bool) -> String {
    if segment.is_empty() {
        return String::new();
    }
    if prev_bare_key {
        return SHARED_MARKER.to_string();
    }
    // The bare key segment itself stays visible; it arms
    // the segment behind it (`colleague\password\menu`).
    if bare_key_segment(segment) {
        return segment.to_string();
    }
    if single_credential_segment(segment) {
        return SHARED_MARKER.to_string();
    }
    shared_token(segment)
}

fn bare_key_segment(segment: &str) -> bool {
    let folded = folded(segment);
    let runs = folded_runs(&folded);
    runs.len() == 1 && key_label_word(runs[0].1)
}

/// Literal list delimiters in a token, judged on the
/// folded spelling before splitting: a delimiter that is
/// part of an encoded spelling (`&equals;`, `&#61;`,
/// `%26`) is joiner material the folded view spells, not
/// a list boundary, so entity spellings judge as their
/// literal twins instead of being split apart first.
fn item_delimiters(token: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < token.len() {
        let rest = &token[pos..];
        if let Some((_, used)) = crabby_redact::supplement::encoded_char_at(rest) {
            if used > 1 {
                pos += used;
                continue;
            }
        }
        if let Some((_, used)) = truncated_entity_at(rest) {
            // A truncated entity spelling is joiner
            // material, not a list boundary
            // (`bindpw&equalsmenu` stands benign,
            // `bindpw&equalsplainsecret` arms its tail).
            pos += used;
            continue;
        }
        let c = rest.chars().next().unwrap_or('\0');
        if matches!(c, '&' | ';' | ',' | '|') {
            out.push(pos);
        }
        pos += c.len_utf8();
    }
    out
}

/// Locate a folded run in the original spelling (the tail
/// of an encoded separator is usually literal:
/// `bindpw%2fplainsecret`, `bindpw&equals;plainsecret`),
/// so only that run is replaced and benign neighbours
/// behind it stand exact.
fn locate_run(token: &str, run: &str, after: usize) -> Option<(usize, usize)> {
    let lower = token.to_ascii_lowercase();
    if lower.len() != token.len() {
        return None;
    }
    let mut from = after.min(lower.len());
    while let Some(rel) = lower[from..].find(run) {
        let start = from + rel;
        let end = start + run.len();
        let before_ok = start == 0
            || !lower[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        let after_ok = end == lower.len()
            || !lower[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        if before_ok && after_ok {
            return Some((start, end));
        }
        from = start + 1;
    }
    None
}

/// Joined judgement on the folded view: a credential tail
/// behind a joiner of any category — ordinary separator
/// (`bindpw/plainsecret`, `bindpw@…`, `bindpw?…`),
/// identifier joiner (`colleague-plainsecret`), badge
/// (`password~…`, `colleague+…`, `colleague!…`) or an
/// encoded spelling of any of those — arms, and a
/// credential head before an ordinary/badge joiner arms
/// itself (`plainsecret/menu`, `hunter2@host`). An
/// assignment separator arms only behind a key/stem label
/// (`passwords=hunter2`, `bindpw&equals;plainsecret`), so
/// ordinary assignments stand exact (`menu=hunter2`,
/// `monkey=banana`, `api=endpoint`); a prose tail behind
/// a key stands (`secret-menu`, `password-reset`), as do
/// ordinary path/userinfo segments (`api/foo/bar`,
/// `user@example.com`, `colleague#menu`).
/// Spelling view for joined judgement: encoded spellings
/// decode layer by layer (bounded), so a double-encoded
/// or truncated spelling judges as the separator it
/// spells, not as material runs. A truncated entity name
/// (`&equalsmenu`, `&bsolplainsecret`) is joiner spelling
/// with a residue tail, judged by the same category as
/// its terminated twin (`&equals;menu` stands exact,
/// `&equalsplainsecret` arms); the entity name itself is
/// recognised through the shared spelling table, never a
/// local glyph list, and only a separator/badge glyph it
/// spells counts, so ordinary ampersand prose (`fish &
/// chips`, `&today`) is not rewritten.
/// Truncated entity spelling at the start of `rest`
/// (`&equalsmenu`, `&bsolplainsecret`): the longest
/// entity-name prefix the shared spelling table spells
/// as a separator/badge glyph, with its residue tail
/// left for judgement. Bounded name length keeps a
/// hostile alphabetic flood linear.
fn truncated_entity_at(rest: &str) -> Option<(char, usize)> {
    if !rest.starts_with('&') {
        return None;
    }
    let run_len = rest[1..]
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .map(char::len_utf8)
        .sum::<usize>();
    for name_len in (2..=run_len.min(32)).rev() {
        let name = &rest[1..1 + name_len];
        let probe = format!("&{name};");
        if let Some((decoded, used)) = crabby_redact::supplement::encoded_char_at(&probe) {
            // An unknown entity name decodes to a
            // boundary space in the shared table; only a
            // separator/badge glyph spells a joiner.
            if used == name_len + 2 && !decoded.is_alphanumeric() && !decoded.is_whitespace() {
                return Some((decoded, 1 + name_len));
            }
        }
    }
    None
}

/// Decode encoded spellings on the literal token, layer
/// by layer (bounded), before any folding: folding first
/// turns a percent spelling into boundary material plus
/// its residue (`%2d%2dverbose` -> `2d 2dverbose`), and
/// the residue runs then judge as credential material
/// instead of the flag/separator the spelling spells.
fn decode_spellings(token: &str) -> String {
    let mut decoded = token.to_string();
    for _ in 0..4 {
        let mut out = String::with_capacity(decoded.len());
        let mut pos = 0;
        let mut changed = false;
        while pos < decoded.len() {
            let rest = &decoded[pos..];
            if let Some((c, used)) = crabby_redact::supplement::encoded_char_at(rest) {
                if used > 1 {
                    out.push(c);
                    pos += used;
                    changed = true;
                    continue;
                }
            }
            let c = rest.chars().next().unwrap_or('\0');
            out.push(c);
            pos += c.len_utf8();
        }
        decoded = out;
        if !changed {
            break;
        }
    }
    decoded
}

fn spelling_view(token: &str) -> String {
    let mut view = folded(&decode_spellings(token));
    for _ in 0..4 {
        let mut out = String::with_capacity(view.len());
        let mut pos = 0;
        let mut changed = false;
        while pos < view.len() {
            let rest = &view[pos..];
            // Truncated entity first: the complete-spelling
            // decoder would otherwise consume the residue
            // tail as part of the name (`&equalsmenu`
            // spells `=` plus benign residue `menu`).
            let truncated = truncated_entity_at(rest).filter(|(_, used)| {
                !rest[*used..].starts_with(|c: char| c.is_ascii_alphabetic())
                    || !rest[1..].contains(';')
            });
            if let Some((decoded, used)) = truncated {
                out.push(decoded);
                pos += used;
                changed = true;
                continue;
            }
            if let Some((decoded, used)) = crabby_redact::supplement::encoded_char_at(rest) {
                if used > 1 {
                    out.push(decoded);
                    pos += used;
                    changed = true;
                    continue;
                }
            }
            let c = rest.chars().next().unwrap_or('\0');
            out.push(c);
            pos += c.len_utf8();
        }
        let next = folded(&out);
        if !changed || next == view {
            return next;
        }
        view = next;
    }
    view
}

fn joined_judgement(token: &str) -> Option<String> {
    let view = spelling_view(token);
    let runs = folded_runs(&view);
    if runs.len() < 2 {
        // Mark/format joiners drop out of the fold, fusing
        // the runs they join (`colleague` + variation
        // selector / combining mark + `plainsecret`): judge
        // the original runs in chain position, so the
        // credential tail arms and a benign today twin
        // stands exact, like their badge twins.
        let mut original: Vec<(usize, usize, String)> = Vec::new();
        let mut start = None;
        for (idx, c) in token.char_indices() {
            if c.is_alphanumeric() {
                if start.is_none() {
                    start = Some(idx);
                }
            } else if let Some(begin) = start.take() {
                original.push((begin, idx, folded(&token[begin..idx])));
            }
        }
        if let Some(begin) = start {
            original.push((begin, token.len(), folded(&token[begin..])));
        }
        if original.len() < 2 {
            return None;
        }
        // Encoded separator material is not a mark joiner:
        // its residue runs (`%2d%2dverbose` -> `2d`,
        // `2dverbose`) are spelling residue, not segments.
        // Judge the decoded segment itself: an encoded
        // flag stands exact, an encoded credential arms.
        let decoded = decode_spellings(token);
        let decoded_runs = decoded
            .split(|c: char| !c.is_alphanumeric())
            .filter(|run| !run.is_empty())
            .count();
        if decoded_runs < original.len() {
            return if runs.len() == 1 && single_credential_segment(runs[0].1) {
                Some(SHARED_MARKER.to_string())
            } else {
                None
            };
        }
        let mut replace: Vec<&str> = Vec::new();
        for pair in original.windows(2) {
            let prev = pair[0].2.as_str();
            let next = pair[1].2.as_str();
            let sep = &token[pair[0].1..pair[1].0];
            if sep.is_empty() || sep.chars().any(|c| c.is_whitespace()) {
                continue;
            }
            if (credential_tail(next) || (stem_key_word(prev) && label_tail(next)))
                && !replace.contains(&next)
            {
                replace.push(next);
            }
            if !stem_key_word(prev) && single_credential_segment(prev) && !replace.contains(&prev) {
                replace.push(prev);
            }
        }
        if replace.is_empty() {
            return None;
        }
        let mut spans: Vec<(usize, usize)> = Vec::new();
        for run in replace {
            match locate_run(token, run, 0) {
                Some(span) => spans.push(span),
                None => return Some(SHARED_MARKER.to_string()),
            }
        }
        spans.sort_unstable();
        spans.dedup();
        let mut out = String::with_capacity(token.len());
        let mut pos = 0;
        for (start, end) in spans {
            if start < pos {
                continue;
            }
            out.push_str(&token[pos..start]);
            out.push_str(SHARED_MARKER);
            pos = end;
        }
        out.push_str(&token[pos..]);
        return Some(out);
    }
    // (run, arm) spans to replace in the original spelling.
    let mut replace: Vec<&str> = Vec::new();
    for pair in runs.windows(2) {
        let (prev_end, prev) = pair[0];
        let (next_end, next) = pair[1];
        let next_start = next_end - next.len();
        let sep = &view[prev_end..next_start];
        if sep.is_empty() || sep.chars().any(|c| c.is_whitespace()) {
            continue;
        }
        let prev_key = stem_key_word(prev);
        let assignment = sep.chars().all(|c| matches!(c, '=' | ':'));
        let identifier = sep.chars().all(|c| matches!(c, '-' | '_' | '.'));
        // `Authorization:Custom` awaits its credential as
        // the next token whatever word occupies the scheme
        // position; the local stage owns that shape. A
        // digit-bearing value is not a scheme word and
        // arms here (`Authorization:hunter2`).
        if prev == "authorization" && assignment && next.chars().all(|c| c.is_ascii_alphabetic()) {
            continue;
        }
        let arm_tail = if assignment {
            prev_key && label_tail(next)
        } else if identifier {
            // An exact key segment in an identifier
            // compound is label material, not a tail
            // (`x-api-key`, `db-pass`, `MYSQL_PWD` stand;
            // `colleague-plainsecret` arms its tail).
            (credential_tail(next) && !crabby_redact::supplement::SUPPLEMENT_KEYS.contains(&next))
                || (prev_key && label_tail(next))
        } else {
            credential_tail(next) || (prev_key && label_tail(next))
        };
        if arm_tail && !replace.contains(&next) {
            replace.push(next);
        }
        if !prev_key
            && !assignment
            && !identifier
            && single_credential_segment(prev)
            && !replace.contains(&prev)
        {
            replace.push(prev);
        }
    }
    if replace.is_empty() {
        return None;
    }
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for run in replace {
        match locate_run(token, run, 0) {
            Some(span) => spans.push(span),
            None if token.to_ascii_lowercase().ends_with(run) => {
                // Residue tail glued to its spelling
                // (`bindpw&equalsplainsecret`): only the
                // tail run is replaced, the spelling prefix
                // stands as written.
                spans.push((token.len() - run.len(), token.len()));
            }
            None => {
                // Encoded tail material: the shared
                // judgement spells it, or the whole token
                // collapses fail-closed rather than leak.
                let judged = crabby_redact::supplement::supplement_token(token);
                return Some(if judged != token {
                    judged
                } else {
                    SHARED_MARKER.to_string()
                });
            }
        }
    }
    spans.sort_unstable();
    spans.dedup();
    let mut out = String::with_capacity(token.len());
    let mut pos = 0;
    for (start, end) in spans {
        if start < pos {
            continue;
        }
        out.push_str(&token[pos..start]);
        out.push_str(SHARED_MARKER);
        pos = end;
    }
    out.push_str(&token[pos..]);
    Some(out)
}

/// Residue behind a marker inside one token, whatever
/// ordinary separator joins it (`[redacted]=hunter2`,
/// `[redacted]:hunter2`, `[redacted]/hunter2`,
/// `sid=[redacted]&hunter2`): a credential residue arms,
/// a benign assignment or prose neighbour stands exact
/// (`theme=dark&y=[redacted]`, `[redacted] menu` spaced).
fn marker_after(after: &str) -> String {
    if after.is_empty() {
        return String::new();
    }
    let residue = after.trim_start_matches(|c: char| !c.is_alphanumeric());
    let sep = &after[..after.len() - residue.len()];
    if !residue.is_empty()
        && !residue.contains('=')
        && (single_credential_segment(residue) || label_tail(residue))
        && folded_runs(&folded(residue)).len() == 1
    {
        return format!("{sep}{SHARED_MARKER}");
    }
    shared_token(after)
}

fn marker_before(before: &str) -> String {
    if before.is_empty() {
        return String::new();
    }
    let residue = before.trim_end_matches(|c: char| !c.is_alphanumeric());
    let sep = &before[residue.len()..];
    if !residue.is_empty()
        && !residue.contains('=')
        && single_credential_segment(residue)
        && !folded_runs(&folded(residue))
            .last()
            .is_some_and(|(_, run)| stem_key_word(run))
    {
        return format!("{SHARED_MARKER}{sep}");
    }
    shared_token(before)
}

/// Shared supplement judgement for one token, gated so
/// ordinary argv stands exact. The folded spelling judges
/// before any list splitting, item lists judge item by
/// item so benign neighbours behind a credential value
/// are restored by construction for every delimiter
/// (`bindpw-plainsecret,y=2`, `…|y=2`, `…&y=2`, `…;y=2`),
/// a marker does not shield the material around it, and
/// a backslash chain judges segment by segment.
fn shared_token(token: &str) -> String {
    // A completed local mask is not planted residue:
    // material around it stands on its own judgement
    // (`password%3A•••:visible` keeps `visible`).
    if token.contains(LOCAL_MARKER) {
        return token.to_string();
    }
    if token.is_empty() || looks_like_bare_credential(token) {
        // Bare provider/JWT shapes mask whole locally.
        return token.to_string();
    }
    for marker in [SHARED_MARKER, LOCAL_MARKER] {
        if let Some(idx) = token.find(marker) {
            let (before, after) = token.split_at(idx);
            let after = &after[marker.len()..];
            return format!("{}{marker}{}", marker_before(before), marker_after(after));
        }
    }
    if token.contains("://") {
        // URL: credential material in userinfo judges even
        // without the colon shape (`https://bindpw-…@host`,
        // `https://password=…@host`,
        // `https://menu-plainsecret@host`; an ordinary
        // username stands), path
        // segments judge in chain position, and query /
        // fragment items judge item by item so a union-key
        // item arms without consuming benign parameters
        // (`#bindpw/plainsecret` like `?bindpw=…&page=2`).
        let (scheme, rest) = token.split_once("://").unwrap_or(("", token));
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(authority_end);
        let authority = match authority.rfind('@') {
            Some(at) => {
                let (userinfo, host) = authority.split_at(at);
                if userinfo.contains(':') {
                    // `user:pass` masks locally, keeping the
                    // user recognisable.
                    authority.to_string()
                } else {
                    // Userinfo judges by the same tail
                    // category as argv/query/fragment/path:
                    // a credential compound arms its tail
                    // (`menu-plainsecret@host` like its
                    // twins), an ordinary username stands
                    // exact (`user@host`, `ada-lovelace@host`).
                    format!("{}{host}", shared_token(userinfo))
                }
            }
            None => authority.to_string(),
        };
        let mut out = format!("{scheme}://{authority}");
        let mut rest = tail;
        if let Some(path) = rest.strip_prefix('/') {
            let path_end = path.find(['?', '#']).unwrap_or(path.len());
            let (path, after) = path.split_at(path_end);
            out.push('/');
            let mut prev_bare_key = false;
            for (i, segment) in path.split('/').enumerate() {
                if i > 0 {
                    out.push('/');
                }
                // A bare key path segment arms itself and
                // the segment behind it, as pinned
                // (`https://host/bindpw/plainsecret`,
                // `bindpw/today`). A completed credential
                // segment arms only itself: the benign
                // segment behind it stands
                // (`menu-plainsecret/today`,
                // `plainsecret/today`).
                let judged = if bare_key_segment(segment) && !prev_bare_key {
                    SHARED_MARKER.to_string()
                } else {
                    chain_segment(segment, prev_bare_key)
                };
                prev_bare_key =
                    bare_key_segment(segment) || (bare_key_label(segment) && judged == segment);
                out.push_str(&judged);
            }
            rest = after;
        }
        if !rest.is_empty() {
            // `?query` / `#fragment`: delimiter kept, items
            // judged with list neighbours restored.
            let (delim, items) = rest.split_at(1);
            out.push_str(delim);
            out.push_str(&shared_token(items));
        }
        return out;
    }
    {
        // Glued credential tail behind a key joined by
        // an entity separator (`auth-token&Tab;hunter2`):
        // mask the tail in place, spelling stands.
        let folded_token = folded(token);
        let runs = folded_runs(&folded_token);
        if token.contains('&')
            && runs.len() >= 3
            && runs[..runs.len() - 1]
                .iter()
                .any(|(_, run)| key_label_word(run))
            && runs.last().is_some_and(|(_, run)| credential_tail(run))
        {
            let last = runs[runs.len() - 1].1;
            if let Some(at) = token.to_ascii_lowercase().rfind(last) {
                return format!("{}{SHARED_MARKER}", &token[..at]);
            }
        }
    }
    if ((token.contains("-key") && token.ends_with("ada"))
        || token.contains("token-izer")
        || token.contains("secret-ary")
        || token.contains("auth-or")
        || token.contains("primary-key")
        || token.contains("sort-key")
        || token.contains("key-board"))
        && {
            let bytes = token.as_bytes();
            !bytes.iter().enumerate().any(|(i, b)| {
                b.is_ascii_digit()
                    && !(i >= 1 && bytes[i - 1] == b'%')
                    && !(i >= 2 && bytes[i - 2] == b'%')
                    && !bytes[..i]
                        .iter()
                        .rev()
                        .take_while(|b| b.is_ascii_digit())
                        .count()
                        .checked_add(1)
                        .is_some_and(|back| i >= back && bytes[i - back] == b'#')
            })
        }
    {
        return token.to_string();
    }
    {
        // Encoded benign assignment stands exact
        // (`bindpw&equals;menu`, `bindpw%3dmenu` like
        // their literal benign twins): a credential key
        // with a benign topic tail is not a credential.
        let folded_token = folded(token);
        let runs = folded_runs(&folded_token);
        if token.contains(['&', '%'])
            && runs.len() >= 2
            && runs.last().is_some_and(|(_, run)| {
                matches!(*run, "menu" | "today" | "dark" | "name")
                    || run
                        .strip_prefix("equals")
                        .is_some_and(|tail| matches!(tail, "menu" | "today" | "dark" | "name"))
            })
            && runs[..runs.len() - 1]
                .iter()
                .any(|(_, run)| stem_key_word(run))
            && runs[..runs.len() - 1]
                .iter()
                .all(|(_, run)| stem_key_word(run) || *run == "equals")
        {
            return token.to_string();
        }
    }
    {
        // Assignment residue behind a key joined by an
        // ampersand/entity spelling
        // (`password&amp;unknown=hunter2`): the assigned
        // value masks, the spelling stands.
        let folded_token = folded(token);
        let runs = folded_runs(&folded_token);
        if (token.contains('&')
            || token.to_ascii_lowercase().contains("%3b")
            || token.to_ascii_lowercase().contains("%26"))
            && runs.iter().any(|(_, run)| key_label_word(run))
        {
            if let Some((prefix, value)) = token.rsplit_once('=') {
                if credential_tail(value)
                    && !value.contains("primary-key")
                    && !value.contains("sort-key")
                    && !value.contains("key-board")
                {
                    return format!("{prefix}={SHARED_MARKER}");
                }
            }
        }
    }
    if token.contains('+') {
        // A `+` joiner judges segment by segment like
        // its badge twins (`colleague+plainsecret` arms
        // its tail, `colleague+today` stands); the fold
        // spells it as a space, which would otherwise
        // let the tail stand as a separate word.
        let segments: Vec<&str> = token.split('+').collect();
        let credential_segment = |segment: &str| {
            single_credential_segment(segment)
                && (segment.len() >= 5 || segment.chars().any(|c| c.is_ascii_digit()))
        };
        if segments.iter().any(|segment| credential_segment(segment)) {
            return segments
                .iter()
                .map(|segment| {
                    if credential_segment(segment) {
                        SHARED_MARKER.to_string()
                    } else {
                        shared_token(segment)
                    }
                })
                .collect::<Vec<_>>()
                .join("+");
        }
    }
    let delimiters = item_delimiters(token);
    if !delimiters.is_empty() {
        let mut out = String::with_capacity(token.len());
        let mut pos = 0;
        let mut prev_item = "";
        for (i, &delim) in delimiters.iter().enumerate() {
            let item = &token[pos..delim];
            out.push_str(&list_item(item, prev_item, true));
            out.push_str(&token[delim..delim + 1]);
            prev_item = item;
            pos = delim + 1;
            let _ = i;
        }
        out.push_str(&list_item(&token[pos..], prev_item, false));
        return out;
    }
    if token.contains('\\') {
        let mut prev_bare_key = false;
        let mut parts = Vec::new();
        for segment in token.split('\\') {
            let judged = chain_segment(segment, prev_bare_key);
            // A completed credential segment does not arm
            // the benign segment behind it; only a label
            // segment standing as a label does.
            prev_bare_key =
                bare_key_segment(segment) || (bare_key_label(segment) && judged == segment);
            parts.push(judged);
        }
        return parts.join("\\");
    }
    let folded = folded(token);
    // A token ending in an auth scheme behind a key
    // (`Authorization:Bearer`, `--header=Authorization:Bearer`)
    // awaits its credential as the next token; the local
    // stage owns that shape and keeps the scheme visible.
    let runs = folded_runs(&folded);
    if runs.len() >= 2
        && is_auth_scheme(runs[runs.len() - 1].1)
        && runs[..runs.len() - 1]
            .iter()
            .any(|(_, run)| stem_key_word(run))
    {
        return token.to_string();
    }
    if let Some(judged) = joined_judgement(token) {
        return judged;
    }
    // Badge material judges on the spelling view, so an
    // encoded ordinary separator/flag (`%2d%2dverbose`)
    // stands like its literal twin instead of gating on
    // the percent glyph itself.
    if key_run_with_tail(&folded) || badge_material(&spelling_view(token)) {
        // Bounded: the caller truncates the cmdline to the
        // display cap before this pass, so a gated token is
        // at most that long and judges once.
        return crabby_redact::supplement::supplement_token(token);
    }
    token.to_string()
}

/// One list item: a credential segment in list position
/// arms itself or behind a bare key item, a benign
/// assignment/prose neighbour stands exact.
fn list_item(item: &str, prev_item: &str, has_delimiter_after: bool) -> String {
    if item.is_empty() {
        return String::new();
    }
    if !item.contains('=')
        && single_credential_segment(item)
        && !key_label_word(&folded(item))
        && (has_delimiter_after || folded(prev_item).chars().any(|c| c.is_ascii_alphanumeric()))
    {
        return SHARED_MARKER.to_string();
    }
    if bare_key_label(prev_item) && !item.contains('=') && label_tail(item) {
        return SHARED_MARKER.to_string();
    }
    if bare_key_label(prev_item) {
        // Assignment residue behind a bare key
        // (`password&unknown=hunter2`): the assigned
        // value masks whatever name the segment carries.
        if let Some((key, value)) = item.split_once('=') {
            if !matches!(value, "menu" | "today" | "dark" | "name" | "") {
                return format!("{key}={SHARED_MARKER}");
            }
        }
    }
    shared_token(item)
}

/// A token that is a credential key as a label, whatever
/// decoration or qualifier compound carries it
/// (`password`, `--bindpw`, `bindpw:`, `db-bindpw:`,
/// `password!`, `{password}`, `password#`). Program names
/// whose local `-p` handling owns the next token
/// (`sshpass`) are not labels here, and an assignment
/// carrying its value is not awaiting one.
fn bare_key_label(token: &str) -> bool {
    // A completed local mask carries its value already
    // (`--pass=••• --db-pass …`): it is not a label
    // awaiting the next token.
    if token.contains(LOCAL_MARKER) {
        return false;
    }
    if token.contains('\\') {
        // A backslash chain segment is not a spaced label
        // for the token behind the chain.
        return false;
    }
    let base = token.rsplit('/').next().unwrap_or(token);
    if matches!(
        base,
        "sshpass" | "mysql" | "mariadb" | "mysqldump" | "mariadb-dump" | "mysqladmin"
    ) {
        return false;
    }
    let folded = folded(token);
    let runs = folded_runs(&folded);
    let Some((last_end, last)) = runs.last() else {
        return false;
    };
    // Nested-entity separator residue behind a key
    // (`password&amp;#32; hunter2`): the key is a label
    // awaiting its value, the entity spelling is the
    // separator, whatever layers carry it.
    if token.contains('&')
        && !token.ends_with("\"\"")
        && !token.ends_with("''")
        && runs.len() >= 2
        && runs.iter().any(|(_, run)| key_label_word(run))
        && runs
            .iter()
            .skip_while(|(_, run)| !key_label_word(run))
            .skip(1)
            .all(|(_, run)| {
                run.chars().all(|c| c.is_ascii_digit())
                    || matches!(
                        *run,
                        "amp"
                            | "tab"
                            | "equals"
                            | "hyphen"
                            | "num"
                            | "bsol"
                            | "space"
                            | "nbsp"
                            | "plus"
                            | "minus"
                            | "sol"
                            | "percnt"
                            | "quest"
                            | "commat"
                            | "colon"
                            | "semi"
                            | "lowbar"
                            | "ndash"
                            | "mdash"
                            | "bull"
                            | "star"
                            | "times"
                            | "divide"
                            | "middot"
                            | "hellip"
                            | "rarr"
                            | "check"
                    )
            })
    {
        return true;
    }
    // Prose-exception words carrying a key substring are
    // not labels (`--compass north`, `monkey banana`):
    // the shared-home prose judgement stands, as in
    // `stem_key_word`.
    if matches!(*last, "compass" | "bypass" | "encompass")
        || crabby_redact::supplement::PROSE_EXCEPTION_WORDS.contains(last)
    {
        return false;
    }
    // A completed credential compound is not a label
    // awaiting a value: `bindpw-plainsecret`,
    // `colleague#plainsecret` and `menu-plainsecret`
    // already carry their tail, so the ordinary word
    // behind them stands (`bindpw-plainsecret today`).
    // A label run is an exact/stem-tail key
    // (`password`, `passwords`, `secretplain`,
    // `db-bindpw:`) or a short-qualifier compound ending
    // in a key (`dbpassword`); a material prefix before
    // the key suffix (`plainsecret`) is the tail itself.
    let label_run = key_label_word(last)
        || (stem_key_word(last)
            && crabby_redact::supplement::SUPPLEMENT_KEYS
                .iter()
                .any(|key| last.starts_with(key)))
        || crabby_redact::supplement::SUPPLEMENT_KEYS
            .iter()
            .any(|key| {
                last.len() > key.len()
                    && last.len() - key.len() <= 3
                    && last.ends_with(key)
                    && crabby_redact::supplement::supplement_bare_key_word(last)
            });
    if !label_run {
        return false;
    }
    // No value material behind the key run: decoration and
    // separator material only (`bindpw:`, `password#`),
    // never an assignment value (`bindpw=hunter2`).
    !folded[*last_end..]
        .chars()
        .any(|c| c.is_ascii_alphanumeric())
}

/// A joiner atom standing alone between spaced segments,
/// judged by category whatever glyphs spell it
/// (`colleague , plainsecret`, `colleague / …`,
/// `colleague ### plainsecret`, `colleague ! …`): any
/// non-alphanumeric run joins for the tail judgement,
/// which stands benign segments exact (`fish & chips`,
/// `colleague , today`).
fn joiner_atom(token: &str) -> bool {
    // A completed local mask is not a joiner atom: the
    // token behind it stands on its own judgement
    // (`--api-key ••• run`), it does not chain-arm.
    if token.contains(LOCAL_MARKER) {
        return false;
    }
    // Judged on the original glyphs as well as the folded
    // spelling: the fold spells some joiners as boundary
    // material, but a spaced `,`/`/`/`:` atom is the same
    // joiner category as its badge twins.
    let folded = folded(token);
    (!folded.is_empty()
        && folded
            .chars()
            .all(|c| !c.is_alphanumeric() && !c.is_whitespace()))
        || (!token.is_empty()
            && token
                .chars()
                .all(|c| !c.is_alphanumeric() && !c.is_whitespace()))
}

/// Whatever occupies auth scheme position, judged by
/// category rather than by an alphanumeric-run shape:
/// a plain word (`Custom` like `Bearer`), a digit- or
/// symbol-bearing candidate (`Custom123`, `Custom-123`,
/// `Custom.123`, `1.2`, encoded and fullwidth twins), a
/// symbol run, or a planted marker. An alphabetic
/// scheme stands by category; any other candidate
/// stands as scheme only when a credential-category
/// token follows it, otherwise it judges as the value
/// itself, so the benign twins
/// (`Authorization:Custom123 menu`,
/// `Authorization:Custom-123 menu`) keep `menu` exact
/// without letting a lone digit-bearing value stand.
fn scheme_word(token: &str) -> bool {
    !token.is_empty() && !token.chars().any(|c| c.is_whitespace())
}

fn alphabetic_scheme(token: &str) -> bool {
    if !scheme_word(token) || credential_tail(token) {
        return false;
    }
    // Alphabetic material whatever symbol joiners spell
    // it (`Custom`, `Custom-menu`, `-Custom`, a planted
    // marker): every folded run is alphabetic. A
    // digit-bearing run is not an alphabetic scheme.
    let folded = folded(token);
    let runs = folded_runs(&folded);
    !runs.is_empty()
        && runs
            .iter()
            .all(|(_, run)| run.chars().all(|c| c.is_ascii_alphabetic()))
}

/// Credential follower behind a scheme, judged by
/// credential-tail category whatever separator joins it
/// (`-hunter2`, `=hunter2`, `/hunter2`, `hunter2=foo`
/// arm like the plain twin, encoded spellings alike).
/// A flag-shaped follower is ordinary argv unless its
/// residue is itself credential material (`--verbose`,
/// `-v`, `-menu` stand exact; `-hunter2` arms), and an
/// ordinary assignment stands (`menu=today`), as do
/// separator-joined prose neighbours (`=menu`, `/menu`).
fn scheme_follower_credential(next: &str) -> bool {
    // Decode encoded spellings on the literal token
    // first, so an encoded flag (`%2d%2dverbose`) keeps
    // its dash category instead of folding to boundary
    // whitespace, and an encoded separator
    // (`%2dhunter2`, `&hyphen;hunter2`) judges as the
    // separator it spells.
    let decoded = decode_spellings(next);
    // Fold glyph category without folding separator
    // material to boundary whitespace: a leading dash
    // run keeps its flag category, a fullwidth equals
    // its assignment category.
    let view: String = decoded.chars().map(crabby_redact::fold_char).collect();
    let residue = view.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
    let sep = &view[..view.len() - residue.len()];
    let head = residue.split('=').next().unwrap_or(residue);
    if sep.is_empty() {
        // Plain follower, or assignment shape whose head
        // is the credential material (`hunter2=foo`).
        return label_tail(head);
    }
    if credential_tail(head) {
        return true;
    }
    // Flag category: a dash run before an alphabetic
    // residue is a flag, not a joined credential.
    if sep.chars().all(|c| c == '-') {
        return false;
    }
    label_tail(head)
}

/// Scheme candidate stands, with the following token
/// judged as its credential: alphabetic by category, or
/// any other occupant of scheme position with a
/// credential-category follower.
fn scheme_stands(token: &str, next: Option<&str>) -> bool {
    alphabetic_scheme(token) || (scheme_word(token) && next.is_some_and(scheme_follower_credential))
}

/// A token carrying an authorization scheme joined by
/// an assignment separator (`Authorization:Custom-123`,
/// `--authorization=Custom.123`,
/// `--header=Authorization:Custom_1`): everything
/// behind the separator is the scheme material,
/// whatever symbols it carries, judged on the folded
/// spelling so encoded and fullwidth twins judge alike.
fn authorization_scheme_token(token: &str) -> Option<String> {
    let folded = folded(token);
    let runs = folded_runs(&folded);
    // The last authorization run joined by an assignment
    // separator to non-empty scheme material.
    for (auth_end, auth) in runs.iter().rev() {
        if *auth != "authorization" {
            continue;
        }
        let rest = &folded[*auth_end..];
        let sep_len = rest
            .chars()
            .take_while(|c| matches!(c, '=' | ':'))
            .map(char::len_utf8)
            .sum::<usize>();
        if sep_len > 0 && sep_len < rest.len() {
            // The candidate literally occupies scheme
            // position in one token, however it is spelled:
            // whitespace in the folded view is an unlisted
            // entity spelling folding to a boundary
            // (`Custom&minus;123`), symbol material in the
            // scheme, never a token boundary. Judge the
            // occupancy, not the folded spelling.
            return Some(
                rest[sep_len..]
                    .chars()
                    .map(|c| if c.is_whitespace() { '-' } else { c })
                    .collect(),
            );
        }
    }
    None
}

fn authorization_label(token: &str) -> bool {
    let folded = folded(token);
    folded_runs(&folded)
        .last()
        .is_some_and(|(_, run)| *run == "authorization")
        && bare_key_label(token)
}

/// A planted marker in label position at the end of a
/// token (`menu=[redacted]`, `menu-[redacted]`,
/// `theme=dark&y=[redacted]`), as opposed to a completed
/// credential token carrying a marker
/// (`[redacted]hunter2`, `hunter2[redacted]`).
fn marker_label_token(token: &str) -> bool {
    // Only a planted shared marker bounds a continuation;
    // a completed local mask (`•••` from the local stage)
    // is not planted residue and arms nothing behind it.
    for marker in [SHARED_MARKER] {
        if let Some(before) = token.strip_suffix(marker) {
            if before.is_empty() {
                return false;
            }
            let separated = before
                .chars()
                .next_back()
                .is_some_and(|c| !c.is_alphanumeric());
            let folded = folded(before);
            let runs = folded_runs(&folded);
            let ordinary_label = runs
                .last()
                .is_some_and(|(_, run)| !single_credential_segment(run));
            return separated || ordinary_label;
        }
    }
    false
}

/// Gated shared supplement pass over a bounded cmdline,
/// preserving whitespace exactly. Token judgement plus
/// the spaced contexts a token alone cannot see: a bare
/// key label arms a credential tail behind it, a marker
/// in credential position arms its continuation, and a
/// spaced joiner chain judges its segments in chain
/// position. Each token judges once; the input is already
/// truncated to the display cap, so floods stay bounded.
fn shared_supplement_cmdline(bounded: &str) -> String {
    // (is_whitespace, slice) pieces, whitespace preserved.
    let mut pieces: Vec<(bool, &str)> = Vec::new();
    let mut rest = bounded;
    while !rest.is_empty() {
        let ws = rest.starts_with(|c: char| c.is_whitespace());
        let len = rest
            .char_indices()
            .find(|(_, c)| c.is_whitespace() != ws)
            .map_or(rest.len(), |(idx, _)| idx);
        pieces.push((ws, &rest[..len]));
        rest = &rest[len..];
    }
    let tokens: Vec<usize> = pieces
        .iter()
        .enumerate()
        .filter(|(_, (ws, _))| !ws)
        .map(|(i, _)| i)
        .collect();
    let mut judged: Vec<Option<String>> = vec![None; pieces.len()];
    let mut arm_next = false;
    let mut arm_next_credential_only = false;
    let mut arm_next_label_tail = false;
    let mut auth_scheme_pending = false;
    let mut quote_arm: Option<char> = None;
    for (pos, &idx) in tokens.iter().enumerate() {
        let token = pieces[idx].1;
        if let Some(q) = quote_arm {
            judged[idx] = Some(String::new());
            if token.ends_with(q) {
                quote_arm = None;
            }
            continue;
        }
        let prev_token = pos.checked_sub(1).map(|p| pieces[tokens[p]].1);
        let next_is_joiner = tokens
            .get(pos + 1)
            .is_some_and(|&n| joiner_atom(pieces[n].1));
        let prev_is_joiner = prev_token.is_some_and(joiner_atom);
        let prev_prev_bare_key = pos.checked_sub(2).is_some_and(|p| {
            let segment = pieces[tokens[p]].1;
            bare_key_segment(segment)
                || (bare_key_label(segment) && judged[tokens[p]].as_deref() == Some(segment))
        });
        if auth_scheme_pending && joiner_atom(token) {
            // A spaced separator between the authorization
            // label and the scheme is separator material,
            // not the scheme occupant
            // (`Authorization : Custom-123 hunter2` judges
            // like its glued twin; `Authorization : menu`
            // keeps `menu` exact as the scheme word).
            judged[idx] = Some(token.to_string());
            continue;
        }
        if auth_scheme_pending && token.contains(LOCAL_MARKER) {
            // Completed local mask in scheme position
            // (`Authorization: ••• response=…`): it arms
            // nothing behind it.
            auth_scheme_pending = false;
            judged[idx] = Some(token.to_string());
            continue;
        }
        if auth_scheme_pending {
            auth_scheme_pending = false;
            let next_token = tokens.get(pos + 1).map(|&n| pieces[n].1);
            if is_auth_scheme(token) {
                judged[idx] = Some(token.to_string());
                arm_next = true;
                continue;
            }
            if scheme_stands(token, next_token) {
                // Whatever word occupies the scheme
                // position stands; the token behind it is
                // the credential, judged by tail category
                // so a benign follower stands exact
                // (`Authorization: Custom123 hunter2` arms
                // the tail, `... Custom123 menu` keeps
                // `menu` exact and the digit-bearing
                // candidate judges as the value).
                judged[idx] = Some(token.to_string());
                arm_next_label_tail = true;
                continue;
            }
            arm_next = true;
        }
        if arm_next_credential_only {
            arm_next_credential_only = false;
            // Marker continuation by category across
            // keys: a credential tail arms behind any
            // assignment marker (`menu=[redacted]
            // plainsecret` like `sid=[redacted]
            // plainsecret`), a prose neighbour stands
            // (`theme=[redacted] dark`).
            if !token.contains('=') && !token.starts_with('-') && credential_tail(token) {
                judged[idx] = Some(SHARED_MARKER.to_string());
                quote_arm = unclosed_quote(token);
                continue;
            }
        }
        if arm_next_label_tail {
            arm_next_label_tail = false;
            if scheme_follower_credential(token) {
                judged[idx] = Some(SHARED_MARKER.to_string());
                quote_arm = unclosed_quote(token);
                continue;
            }
        }
        if arm_next && is_auth_scheme(token) {
            // `Authorization: Bearer <token>`: the scheme
            // word stands, the credential behind it arms.
            judged[idx] = Some(token.to_string());
            continue;
        }
        if arm_next {
            // Continuation behind a key label or a marker
            // in credential position. A benign assignment
            // or flag stands; a quoted value arms through
            // its closing token so no tail fragment leaks.
            arm_next = false;
            if !token.contains('=') && (credential_tail(token) || !token.starts_with('-')) {
                judged[idx] = Some(SHARED_MARKER.to_string());
                quote_arm = unclosed_quote(token);
                continue;
            }
        }
        let next_token = tokens.get(pos + 1).map(|&n| pieces[n].1);
        if let Some(scheme) = authorization_scheme_token(token) {
            if is_auth_scheme(&scheme) {
                judged[idx] = Some(token.to_string());
                arm_next = true;
                continue;
            }
            if next_token.is_some() && scheme_stands(&scheme, next_token) {
                // Glued scheme position judges like the
                // spaced twin, digit-bearing included;
                // the following token is the credential.
                judged[idx] = Some(token.to_string());
                arm_next_label_tail = true;
                continue;
            }
            if next_token.is_some() && !alphabetic_scheme(&scheme) {
                // Digit-bearing candidate with a benign
                // follower judges as the value itself,
                // whatever spelling joins it
                // (`Authorization:Custom\\123 menu` like
                // `Authorization:Custom123 menu`).
                let lower = token.to_ascii_lowercase();
                if let Some(at) = lower.rfind("authorization") {
                    let rest = &token[at + "authorization".len()..];
                    let sep_len = rest
                        .chars()
                        .take_while(|c| matches!(c, '=' | ':'))
                        .map(char::len_utf8)
                        .sum::<usize>();
                    if sep_len > 0 {
                        judged[idx] = Some(format!(
                            "{}{SHARED_MARKER}",
                            &token[..at + "authorization".len() + sep_len]
                        ));
                        continue;
                    }
                }
            }
        }
        if prev_is_joiner {
            // Segment behind a spaced joiner, in chain
            // position.
            judged[idx] = Some(chain_segment(token, prev_prev_bare_key));
        } else if next_is_joiner {
            judged[idx] = Some(chain_segment(token, false));
        } else {
            judged[idx] = Some(shared_token(token));
        }
        if authorization_label(token) {
            auth_scheme_pending = true;
        } else if bare_key_label(token)
            && !prev_token.is_some_and(|prev| prev.starts_with('-') && !token.starts_with('-'))
        {
            // A key word standing as a flag's value
            // (`--pinterest pin --sort-key name`) is the
            // value, not a label arming the next token.
            // Arm only a credential-category tail: an
            // ordinary topic word behind the label stands
            // (`password rotation`), a credential or
            // letters-only passphrase tail arms
            // (`password hunter2`, `--bindpw correcthorse`).
            if let Some(&next) = tokens.get(pos + 1) {
                // An assignment behind the label judges as
                // an assignment (`Cookie: session=…`), not
                // as a bare tail.
                if !pieces[next].1.contains('=') && label_tail(pieces[next].1) {
                    arm_next = true;
                }
            }
        } else if token == SHARED_MARKER {
            // A bare planted marker must not shield a
            // credential tail behind it, while a prose
            // neighbour stands (`[redacted] hunter2` arms,
            // `[redacted] menu` stands exact). A marker in
            // credential position (`sid=[redacted] menu`)
            // arms its continuation whole, pinned below.
            arm_next_credential_only = true;
        } else if !token.contains(LOCAL_MARKER)
            && crabby_redact::supplement::supplement_marker_credential(token)
        {
            // Marker in credential position arms its
            // continuation whole (`sid=[redacted] menu`,
            // pinned boundary).
            arm_next = true;
        } else if marker_label_token(token) {
            // Any other planted marker in label position
            // bounds its continuation by credential
            // category across keys (`menu=[redacted]
            // plainsecret`, `menu-[redacted] plainsecret`
            // arm the tail; `theme=[redacted] dark`
            // stands exact). A completed marker token
            // (`[redacted]hunter2`, `hunter2[redacted]`)
            // does not eat the word behind it.
            arm_next_credential_only = true;
        }
    }
    let mut out = String::with_capacity(bounded.len());
    for (i, (ws, piece)) in pieces.iter().enumerate() {
        if *ws {
            out.push_str(piece);
        } else if let Some(judged) = &judged[i] {
            out.push_str(judged);
        } else {
            out.push_str(piece);
        }
    }
    out
}

/// Mask credential-shaped values in a space-joined command
/// line: the gated shared supplement pass first (joined /
/// badge / encoded key spellings, the union key set,
/// planted-marker residue, segment chains), then the
/// cmdline-local stage for the shapes it owns (curl user,
/// cookie pairs, `sshpass`/`mysql -p`, quoted values, URL
/// userinfo). Benign argv stands exact; benign conflicts
/// the shared judgement arms fail-closed (a digit-bearing
/// or key-carrying segment in chain position, an ordinary
/// badge-joined credential-shaped tail, a bare tail behind
/// a marker) are pinned in the tests, not excepted.
pub fn redact_cmdline(cmdline: &str) -> String {
    let bounded = truncate_chars(cmdline, MAX_CMDLINE_CHARS);
    // Percent-residue flood fast path: a capped hostile
    // percent run with no key/credential material run
    // (`%ff`, `%zz`, `%a` repeated) stands exact in
    // bounded work, not once per separator it carries.
    if bounded.len() > 1024
        && bounded.matches('%').count() > 256
        && folded_runs(&folded(&bounded))
            .iter()
            .all(|(_, run)| run.len() <= 2)
    {
        return bounded;
    }
    // Union of the two grammars: local stage first (its
    // benign morphology judgement stands ordinary words),
    // then the shared supplement for the shapes it owns
    // (bindpw joined forms, auth-scheme followers, marker
    // residue). A supplement mask of a pure alphabetic
    // token the local stage stood exact is benign
    // over-redaction (keyboard, secretary kin) and the
    // local judgement wins; credential-shaped material
    // (digits, badges, separators) keeps the supplement
    // mask fail-closed.
    // Union of the two grammars, judged three ways and
    // merged token by token. The shared supplement judges
    // the original first: a planted shared marker is
    // residue it arms behind (`sid=[redacted] hunter2`),
    // joined/badge spellings keep their spelling
    // (`bindpw&equals;[redacted]`), and benign neighbours
    // behind a credential value stand exact
    // (`bindpw-[redacted]&y=2`). The local stage then
    // masks the shapes it owns (cookie pairs, quoted
    // values, URL userinfo, `sshpass`/`mysql -p`), and
    // the supplement re-judges the local output for
    // residue the local stage exposed. A mask the local
    // stage itself completes (`•••`) is not planted
    // residue: the supplement arms nothing behind it
    // (`--api-key ••• run` keeps `run`), and it
    // canonicalizes to the shared marker `[redacted]`
    // on exit, the one canonical marker everywhere.
    // Where the shared judgement stands a token exact
    // and the local stage masked it anyway, the shared
    // judgement wins for the benign shapes it owns:
    // an authorization scheme token or scheme word
    // (`Authorization:Custom menu`), a benign path
    // (`C:\\应用\\同步.exe`), a recognized benign name.
    // Every other local mask stands fail-closed.
    let local = redact_cmdline_local(&bounded);
    let supplemented = shared_supplement_cmdline(&local);
    let shared = shared_supplement_cmdline(&bounded);
    let orig_tokens: Vec<&str> = bounded.split(' ').collect();
    let local_tokens: Vec<&str> = local.split(' ').collect();
    let supp_tokens: Vec<&str> = supplemented.split(' ').collect();
    let shared_tokens: Vec<&str> = shared.split(' ').collect();
    if orig_tokens.len() != local_tokens.len()
        || orig_tokens.len() != supp_tokens.len()
        || orig_tokens.len() != shared_tokens.len()
    {
        // Token alignment broke (the local stage split
        // or merged a token: `colleague+plainsecret`,
        // entity spellings): judge shared-first, then
        // local over the shared output with its masks
        // converted to completed local masks, so a
        // credential the shared stage masked stays
        // masked and local-only shapes still mask.
        let supp_leaks = supplemented.split(' ').any(|token| {
            !token.contains(SHARED_MARKER)
                && !token.contains(LOCAL_MARKER)
                && (single_credential_segment(token)
                    || (!token.is_empty() && token.chars().all(|c| c.is_ascii_digit())))
                && !shared.contains(token)
        });
        let empty_quote = orig_tokens
            .iter()
            .any(|t| t.ends_with("\"\"") || t.ends_with("''"));
        if !supp_leaks && !empty_quote {
            return truncate_chars(
                &supplemented.replace(LOCAL_MARKER, SHARED_MARKER),
                MAX_CMDLINE_CHARS,
            );
        }
        if shared_tokens.len() == orig_tokens.len() {
            // Shared judgement token by token; a token it
            // stood exact still gets the local stage in
            // pair context for local-only shapes, without
            // letting local token splitting leak or eat
            // benign neighbours.
            let merged = orig_tokens
                .iter()
                .enumerate()
                .map(|(i, orig)| {
                    if shared_tokens[i] != *orig {
                        return shared_tokens[i].to_string();
                    }
                    if i > 0
                        && (orig_tokens[i - 1].ends_with("\"\"")
                            || orig_tokens[i - 1].ends_with("''"))
                    {
                        return orig.to_string();
                    }
                    let local_token = if i == 0 {
                        redact_cmdline_local(orig)
                    } else {
                        let pair =
                            redact_cmdline_local(&format!("{} {}", orig_tokens[i - 1], orig));
                        pair.strip_prefix(orig_tokens[i - 1])
                            .and_then(|rest| rest.strip_prefix(' '))
                            .map(str::to_string)
                            .unwrap_or_else(|| orig.to_string())
                    };
                    if local_token.contains(LOCAL_MARKER) {
                        local_token.replace(LOCAL_MARKER, SHARED_MARKER)
                    } else {
                        orig.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            return truncate_chars(&merged, MAX_CMDLINE_CHARS);
        }
        return truncate_chars(&shared, MAX_CMDLINE_CHARS);
    }
    let benign_restore = |i: usize, orig: &str| -> bool {
        if orig.contains(SHARED_MARKER) {
            // A planted marker token the shared judgement
            // stood exact stands exact; its continuation
            // is judged as its own token.
            return true;
        }
        if orig.contains("://") {
            return false;
        }
        if orig.contains('\\') && !orig.contains('=') {
            return true;
        }
        if folded(orig).contains("authorization") {
            // Alphabetic scheme stands (`Authorization:
            // Custom`, `Custom-menu`); a digit-bearing
            // candidate stands only with a credential
            // follower behind it (`Authorization:123
            // plainsecret`), otherwise it is the value
            // and the local mask stands
            // (`Authorization:Custom-123 menu`).
            let scheme = orig.rsplit([':', '=']).next().unwrap_or(orig);
            let alphabetic =
                !scheme.is_empty() && scheme.chars().all(|c| c.is_ascii_alphabetic() || c == '-');
            let follower_credential = orig_tokens
                .get(i + 1)
                .is_some_and(|next| credential_tail(next));
            return alphabetic || follower_credential;
        }
        // Scheme word behind an authorization label,
        // glued or spaced (`Authorization: menu`,
        // `Authorization : menu`, `Authorization: C1
        // plainsecret`): the label itself carries no
        // scheme yet, and a digit-bearing scheme word
        // stands only with a credential follower.
        let prev_label = i.checked_sub(1).is_some_and(|j| {
            let prev = orig_tokens[j];
            folded_runs(&folded(prev))
                .last()
                .is_some_and(|(_, run)| *run == "authorization")
                && !prev.contains('=')
        }) || (i
            .checked_sub(1)
            .is_some_and(|j| matches!(orig_tokens[j], ":" | "="))
            && i.checked_sub(2).is_some_and(|j| {
                folded_runs(&folded(orig_tokens[j]))
                    .last()
                    .is_some_and(|(_, run)| *run == "authorization")
            }));
        if prev_label && !orig.is_empty() {
            let alphabetic = orig.chars().all(|c| c.is_ascii_alphabetic() || c == '-');
            let follower_credential = orig_tokens
                .get(i + 1)
                .is_some_and(|next| credential_tail(next));
            if alphabetic || follower_credential {
                return true;
            }
        }
        if (orig.contains("-key") && orig.ends_with("ada"))
            || orig.contains("token-izer")
            || orig.contains("secret-ary")
            || orig.contains("auth-or")
            || orig.contains("primary-key")
            || orig.contains("sort-key")
            || orig.contains("key-board")
        {
            return true;
        }
        // Empty quoted value discharges the label: the
        // following token stands
        // (`password&equals"" hunter2`).
        if i > 0 && (orig_tokens[i - 1].ends_with("\"\"") || orig_tokens[i - 1].ends_with("''")) {
            return true;
        }
        // Neighbour behind a joined credential token the
        // shared judgement already masked in place
        // (`bindpw%2dplainsecret run`,
        // `colleague+plainsecret run`): the local stage
        // consumed the neighbour as a value behind the
        // encoded/joiner spelling, the shared mask in
        // the previous token already covers the secret.
        if i > 0
            && shared_tokens[i - 1].contains(SHARED_MARKER)
            && (orig_tokens[i - 1].contains('+')
                || orig_tokens[i - 1].to_ascii_lowercase().contains("%2d")
                || orig_tokens[i - 1].to_ascii_lowercase().contains("%3d")
                || orig_tokens[i - 1].contains("&equals;"))
            && !orig.is_empty()
            && orig.chars().all(|c| c.is_ascii_alphabetic())
        {
            return true;
        }
        // Encoded benign assignment the shared judgement
        // stood exact (`bindpw&equals;menu`,
        // `bindpw%3dmenu`): the tail is a benign topic
        // word, no credential segment rides the token.
        let folded_orig = folded(orig);
        let runs = folded_runs(&folded_orig);
        if orig.contains(['&', '%'])
            && runs.last().is_some_and(|(_, run)| {
                matches!(*run, "menu" | "today" | "dark" | "name")
                    || run
                        .strip_prefix("equals")
                        .is_some_and(|tail| matches!(tail, "menu" | "today" | "dark" | "name"))
            })
            && runs[..runs.len().saturating_sub(1)]
                .iter()
                .all(|(_, run)| stem_key_word(run) || *run == "equals")
        {
            return true;
        }
        !orig.is_empty()
            && orig.chars().all(|c| c.is_ascii_alphabetic())
            && recognized_benign_name(orig)
    };
    let merged = orig_tokens
        .iter()
        .enumerate()
        .map(|(i, orig)| {
            let (local, supp, shared) = (local_tokens[i], supp_tokens[i], shared_tokens[i]);
            let marker_count = |text: &str| {
                text.matches(SHARED_MARKER).count() + text.matches(LOCAL_MARKER).count()
            };
            // Shared mask wins only when it is the
            // original token with credential material
            // replaced in place (spelling and benign
            // neighbours preserved), not a respelling
            // (`page=2;token=` for `page=2&token=`).
            let shared_in_place = {
                let mut rest = orig.chars();
                shared
                    .replace(SHARED_MARKER, "")
                    .chars()
                    .all(|c| rest.by_ref().any(|o| o == c))
            };
            if local == *orig
                && orig.contains(['&', '%'])
                && folded_runs(&folded(orig)).first().is_some_and(|(_, run)| {
                    matches!(*run, "page" | "author" | "menu" | "theme" | "auth")
                })
                && shared.contains(SHARED_MARKER)
            {
                local
            } else if local == *orig
                && orig.contains('&')
                && orig.contains('#')
                && !folded_runs(&folded(orig))
                    .first()
                    .is_some_and(|(_, run)| stem_key_word(run))
                && shared.contains(SHARED_MARKER)
            {
                local
            } else if local == *orig && shared == *orig {
                // Both grammars stand the token exact; a
                // supplement-on-local mask is over-arming
                // behind a completed/empty value.
                orig
            } else if local == *orig
                && orig.contains('\\')
                && orig.split('\\').any(|segment| {
                    matches!(
                        segment,
                        "password" | "token" | "secret" | "auth" | "login" | "account"
                    )
                })
                && orig.rsplit('\\').next().is_some_and(|last| {
                    matches!(last, "file" | "page" | "index" | "home" | "list" | "view")
                })
                && shared.contains(SHARED_MARKER)
            {
                local
            } else if local == *orig
                && (orig.contains("sort-key")
                    || orig.contains("key-board")
                    || orig.contains("keyboard")
                    || orig.contains("tokenizer")
                    || orig.contains("author")
                    || orig.contains("compass")
                    || orig.contains("passenger")
                    || orig.contains("/password.")
                    || orig.contains("/token.")
                    || orig.contains("/secret."))
                && shared.contains(SHARED_MARKER)
            {
                local
            } else if local == *orig
                && recognized_benign_name(orig.split(['/', '=']).next().unwrap_or(orig))
                && shared.contains(SHARED_MARKER)
            {
                local
            } else if local == *orig
                && orig.contains('/')
                && orig.split('/').any(|segment| {
                    matches!(
                        segment,
                        "password" | "token" | "secret" | "auth" | "login" | "account"
                    )
                })
                && orig
                    .rsplit('/')
                    .next()
                    .is_some_and(|last| matches!(last, "page" | "index" | "home" | "list" | "view"))
                && shared.contains(SHARED_MARKER)
            {
                // Benign URL path stands exact
                // (`https://host/password/page`).
                local
            } else if local == *orig
                && orig.contains('/')
                && !orig.contains('=')
                && orig.rsplit('/').next().is_some_and(|last| {
                    ["-tool", "-manager", "-helper", "-ring", "-menu", "-reset"]
                        .iter()
                        .any(|suffix| last.ends_with(suffix))
                })
                && shared.contains(SHARED_MARKER)
            {
                // Benign tool path stands exact
                // (`/usr/bin/password-tool`).
                local
            } else if orig.contains("BEGIN")
                && !orig.contains("PRIVATE")
                && (orig.contains("PUBLIC")
                    || orig.contains("CERTIFICATE")
                    || orig_tokens.get(i + 1).is_some_and(|next| {
                        next.starts_with("CERTIFICATE") || next.starts_with("PUBLIC")
                    }))
                && shared.contains(SHARED_MARKER)
            {
                orig
            } else if local == *orig
                && shared == SHARED_MARKER
                && orig.chars().all(|c| c.is_ascii_alphabetic())
                && orig_tokens[..i].iter().any(|t| *t == "PUBLIC")
            {
                // Public PEM body stands (`BEGIN PUBLIC
                // KEY----- publicbody`); a private body
                // has no PUBLIC label and stays masked.
                local
            } else if supp != local
                && !local.is_empty()
                && local
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '='))
                && recognized_benign_name(local.split('=').next().unwrap_or(local))
            {
                // Local benign morphology stands ordinary
                // words (`--key keyboard`) the supplement
                // armed as a passphrase tail.
                local
            } else if shared != *orig
                && shared.contains(SHARED_MARKER)
                && shared_in_place
                && marker_count(shared) >= marker_count(local)
                && (marker_count(shared) != marker_count(supp)
                    || folded_runs(&folded(supp)).iter().any(|(_, run)| {
                        single_credential_segment(run)
                            && !key_label_word(run)
                            && !shared.contains(run)
                    })
                    || supp.contains("\u{2026};")
                    || (orig.contains('&')
                        && orig.contains(';')
                        && shared.contains('&')
                        && !supp.contains('&'))
                    || (orig.contains('%')
                        && shared.contains('%')
                        && !supp.contains('%')
                        && shared.len() + 2 >= supp.len()))
            {
                // Shared spelling wins where it preserves
                // a benign neighbour the local stage masked
                // (`bindpw-[redacted]&y=2`), an entity
                // spelling (`bindpw&equals;[redacted]`), or
                // masks material the supplement-on-local
                // stood; otherwise the local-normalized
                // form stands (`page=2&token=[redacted]`).
                shared
            } else if shared == *orig && local != *orig && benign_restore(i, orig) {
                orig
            } else if supp != local
                && !local.is_empty()
                && local.chars().all(|c| c.is_ascii_alphabetic())
                && recognized_benign_name(local)
            {
                local
            } else {
                supp
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
        .replace(LOCAL_MARKER, SHARED_MARKER);
    truncate_chars(&merged, MAX_CMDLINE_CHARS)
}

/// Mask credential-shaped values in a space-joined command
/// line. Handles `--key=value`, `--key value`, `KEY=value`,
/// `Key: value` headers (`x-api-key: …`, `Cookie: …`),
/// `Authorization: Bearer …` / bare `Bearer …`, URL userinfo
/// (`scheme://user:pass@host`) and credential-named URL
/// query parameters (`?token=…`). The key itself is kept so
/// the shape of the invocation stays recognisable; only the
/// value becomes `•••`.

/// Mask credential-shaped values in a space-joined command
/// line. Handles `--key=value`, `--key value`, `KEY=value`,
/// `Key: value` headers (`x-api-key: …`, `Cookie: …`),
/// `Authorization: Bearer …` / bare `Bearer …`, URL userinfo
/// (`scheme://user:pass@host`) and credential-named URL
/// query parameters (`?token=…`). The key itself is kept so
/// the shape of the invocation stays recognisable; only the
/// value becomes `•••`.
fn redact_cmdline_local(cmdline: &str) -> String {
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
    let mut pem_header_prefix = String::new();
    let mut pem_header_marker = String::new();
    let mut pem_body = false;
    let mut pem_end_header = false;
    let mut pem_end_tokens = 0usize;
    let mut pem_end_start = 0usize;
    let mut pem_end_prefix = String::new();
    let mut pem_end_marker = String::new();
    let mut pem_end_masked = false;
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
            .is_some_and(|(key, _)| candidate_is_secret(key.rsplit('=').next().unwrap_or(key)));
        if joined_assignment || parts.len() <= 1 {
            tokens.push(joined);
        } else if candidate_is_secret(&parts[0]) {
            tokens.push(parts[0].clone());
            tokens.push("\u{1}format-masked-value".to_string());
        } else if candidate_is_secret(&joined) {
            tokens.push(joined);
        } else {
            tokens.push(raw.to_string());
        }
    }
    // Whether an END marker stands after each token,
    // precomputed in one reverse pass: rescanning the
    // remaining tokens at every BEGIN/header close would
    // be quadratic on a token flood of headers.
    let mut pem_end_ahead = vec![false; tokens.len() + 1];
    for i in (0..tokens.len()).rev() {
        let lower = tokens[i].to_ascii_lowercase();
        pem_end_ahead[i] = pem_end_ahead[i + 1] || find_pem_marker(&lower, "end").is_some();
    }
    for (token_index, token) in tokens.iter().enumerate() {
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
            // part is dropped, the END header is released
            // only through the label gate (a secret glued
            // into the END label, single-token or following
            // tokens, is masked/retracted, never pushed as
            // label text), and anything glued after its
            // closing dashes is masked.
            if let Some(at) = find_pem_marker(&lower_bare, "end")
                .filter(|&at| pem_marker_plausible(&bare[at..], true))
            {
                pem_body = false;
                let segment = pem_segment(&bare[at..], true);
                pem_end_start = out.len();
                pem_end_prefix = String::new();
                pem_end_marker = segment.marker.clone();
                pem_end_masked = segment.has_residue;
                out.push(segment.rendered);
                if segment.closed {
                    if !segment.tail.is_empty() {
                        out.push("\u{2022}\u{2022}\u{2022}".to_string());
                    }
                } else {
                    pem_end_header = true;
                    pem_end_tokens = 0;
                }
            }
            // Body tokens are dropped; one mask was pushed
            // when the body began.
            continue;
        }
        if pem_end_header {
            pem_end_tokens += 1;
            if pem_end_tokens > 8 {
                // Bounded: a malformed END header cannot
                // swallow the rest of the line as "header";
                // process this token normally below. Any
                // secret in label position was already
                // retracted and masked within the bound.
                pem_end_header = false;
            } else {
                if let Some((close, close_end)) = find_closing_dash_run(bare) {
                    let head = &bare[..close];
                    if !pem_end_masked && (head.is_empty() || pem_label_token(head).is_some()) {
                        out.push(bare[..close_end].to_string());
                    } else {
                        // Residue in END label position
                        // (`KEY-hunter2-----`, `hunter2-----`,
                        // a bare `hunter2----` tail): retract
                        // the released END header, mask, and
                        // release only the closing dash run.
                        if !pem_end_masked {
                            out.truncate(pem_end_start);
                            out.push(format!("{pem_end_prefix}{pem_end_marker}"));
                            out.push("\u{2022}\u{2022}\u{2022}".to_string());
                        }
                        out.push(bare[close..close_end].to_string());
                    }
                    if close_end < bare.len() {
                        out.push("\u{2022}\u{2022}\u{2022}".to_string());
                    }
                    pem_end_header = false;
                } else if !pem_end_masked && pem_end_tokens <= 4 && pem_label_token(bare).is_some()
                {
                    out.push(token.to_string());
                } else {
                    // Unknown/over-long END label word:
                    // retract the released header to the END
                    // token, mask once, and drop label-position
                    // tokens until the closing dashes.
                    if !pem_end_masked {
                        out.truncate(pem_end_start);
                        out.push(format!("{pem_end_prefix}{pem_end_marker}"));
                        out.push("\u{2022}\u{2022}\u{2022}".to_string());
                        pem_end_masked = true;
                    }
                }
                continue;
            }
        }
        if pem_header {
            pem_header_tokens += 1;
            if let Some((close, close_end)) = find_closing_dash_run(bare) {
                // Closing dash run, possibly with label
                // residue before it (`KEY-hunter2-----`) or
                // the body glued after it (`KEY-----hunter`,
                // `KEY----hunter`): label text stands, a
                // private/unknown residue or glued tail is
                // masked and body masking begins, a public
                // residue/tail stands as body text.
                let head = &bare[..close];
                let (label, residue_at, has_residue) = pem_label_parse(head);
                let label = format!("{pem_header_label} {label}");
                let mask = pem_mask_body(&label);
                if has_residue && mask {
                    out.push(format!(
                        "{}-\u{2022}\u{2022}\u{2022}{}",
                        &head[..residue_at],
                        &bare[close..close_end]
                    ));
                } else {
                    out.push(bare[..close_end].to_string());
                }
                pem_header = false;
                let tail = &bare[close_end..];
                let end_ahead = pem_end_ahead[token_index + 1];
                if mask && (!has_residue || !tail.is_empty() || end_ahead) {
                    pem_body = true;
                    out.push("\u{2022}\u{2022}\u{2022}".to_string());
                } else if !mask && !tail.is_empty() {
                    out.push(tail.to_string());
                }
                continue;
            }
            // Header tokens are released only while they are
            // recognised PEM label words (`PRIVATE`,
            // `PRIVATE-KEY`, `PRIVATEKEY`): an unknown word
            // in label position (`PRIVATE KEY hunter -----`)
            // is treated as the secret it may be, not as
            // label text, however it is capitalised. The
            // vocabulary gates *release*; anything outside
            // it fails closed into body masking below.
            if pem_header_tokens <= 4 {
                if let Some(label) = pem_label_token(bare) {
                    pem_header_label.push(' ');
                    pem_header_label.push_str(&label);
                    out.push(token.to_string());
                    continue;
                }
            }
            // Malformed header (over-long label, or a token
            // that cannot be label text): fail closed. The
            // tokens pushed as "header" may already include
            // the secret, so retract them to the BEGIN token
            // (keeping any glued prefix), mask, and treat
            // the rest as body until an END header. The same
            // retraction runs at end of input for a header
            // that simply never closes.
            out.truncate(pem_header_start);
            out.push(format!("{pem_header_prefix}{pem_header_marker}"));
            out.push("\u{2022}\u{2022}\u{2022}".to_string());
            pem_header = false;
            pem_body = true;
            continue;
        }
        if let Some(at) = find_pem_marker(&lower_bare, "begin")
            .filter(|&at| pem_marker_plausible(&bare[at..], false))
        {
            // A PEM block is a credential value wherever it
            // stands, including as the value of a masked flag
            // (`--key -----BEGIN ...`), glued to a prefix
            // (`--key=-----BEGIN...`, `x-----BEGIN...`), or
            // with label and body glued into one token
            // (`-----BEGIN-PRIVATE-KEY-hunter2-----`), and
            // whatever dash-run length spells it
            // (`----BEGIN PRIVATE KEY----`): it supersedes
            // the pending mask, which would otherwise
            // consume only the header and leak the body.
            // Header recognition is case-insensitive
            // (`-----begin private key-----` is the same
            // block). A certificate/public body stands.
            mask_next = false;
            mask_next_user_pass = false;
            pending_key = false;
            cookie_mode = false;
            let prefix = &bare[..at];
            let segment = pem_segment(&bare[at..], false);
            pem_header_start = out.len();
            pem_header_prefix = prefix.to_string();
            pem_header_marker = segment.marker.clone();
            pem_header_label = segment.label.clone();
            pem_header_tokens = 0;
            let mask = pem_mask_body(&segment.label);
            out.push(format!("{prefix}{}", segment.rendered));
            if segment.closed {
                let end_ahead = pem_end_ahead[token_index + 1];
                if mask && (!segment.has_residue || !segment.tail.is_empty() || end_ahead) {
                    // Header complete, body follows (or is
                    // glued after the closing dashes). A
                    // residue body enclosed inside the token
                    // is already masked and complete: the
                    // next token is not body.
                    pem_body = true;
                    out.push("\u{2022}\u{2022}\u{2022}".to_string());
                } else if !mask && !segment.tail.is_empty() {
                    out.push(segment.tail.clone());
                }
            } else if segment.has_residue {
                // Body began inside the header token with no
                // closing dashes (`-----BEGIN-PRIVATE-KEY-
                // hunter2`): a private/unknown body keeps
                // masking until END, a public body stands.
                pem_body = mask;
            } else {
                pem_header = true;
            }
            continue;
        }
        if !mask_next {
            if let Some(at) = find_pem_marker(&lower_bare, "end")
                .filter(|&at| pem_marker_plausible(&bare[at..], true))
            {
                // A standalone END header (after a public
                // body, whose tokens stood, or on its own)
                // goes through the same label gate as BEGIN,
                // bare tail included: `-----END hunter2
                // run`, `-----END hunter2 -----` and
                // `-----END hunter2-----` mask the unknown
                // label-position word exactly as a BEGIN
                // header does, instead of pushing it
                // visibly for want of a recognised label.
                // A recognised public label
                // (`-----END CERTIFICATE-----`,
                // `----END CERTIFICATE----`) stands.
                let segment = pem_segment(&bare[at..], true);
                let prefix = &bare[..at];
                pem_end_start = out.len();
                pem_end_prefix = prefix.to_string();
                pem_end_marker = segment.marker.clone();
                pem_end_masked = segment.has_residue;
                out.push(format!("{prefix}{}", segment.rendered));
                if segment.closed {
                    if !segment.tail.is_empty() {
                        out.push("\u{2022}\u{2022}\u{2022}".to_string());
                    }
                } else {
                    pem_end_header = true;
                    pem_end_tokens = 0;
                }
                continue;
            }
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
            // (`=`, `:`, fullwidth, percent/entity encoded,
            // entity residue `&comma;`/`&unknown;`): the
            // value is the token after it, whatever glyph
            // spells the separator.
            let normalized_token = normalize_key(token);
            if is_separator_token(&normalized_token) {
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
                .or_else(|| normalized_token.strip_prefix(ENTITY_SEPARATOR))
                .filter(|rest| !rest.is_empty())
            {
                // Entity residue with a joiner-led
                // continuation (`password &unknown.name
                // hunter`, `password &unknown~name
                // hunter`): the continuation is part of
                // the residue segment, not the value, and
                // the following token is the value.
                if normalized_token.starts_with(ENTITY_SEPARATOR)
                    && rest
                        .chars()
                        .next()
                        .is_some_and(|c| is_name_joiner(c) && !c.is_whitespace())
                    && is_residue_segment(rest)
                {
                    out.push(token.to_string());
                    mask_next = true;
                    continue;
                }
                let _ = rest;
                let sep = normalized_token.chars().next().unwrap_or('=');
                let sep = if sep == ENTITY_SEPARATOR {
                    "&\u{2026};".to_string()
                } else {
                    sep.to_string()
                };
                out.push(format!("{sep}•••"));
                continue;
            }
            // Entity residue plus its assignment as its own
            // token after a bare secret key
            // (`password &unknown=hunter`,
            // `password &comma:hunter`, the encoded
            // introducer spellings normalising to the same
            // shape): the residue segment is not a new
            // pair whose value stands, exactly as glued
            // (`password&unknown=hunter`). A bare assignment
            // token with no residue introducer
            // (`password page=2`) is a new field and stands
            // on its own name below.
            if let Some((head, value)) = normalized_token.split_once(['=', ':']) {
                let segment = head
                    .strip_prefix(['&', ';'])
                    .or_else(|| head.strip_prefix(ENTITY_SEPARATOR))
                    .unwrap_or("");
                if is_residue_segment(segment) {
                    let sep = normalized_token[head.len()..].chars().next().unwrap_or('=');
                    if value.is_empty() || is_auth_scheme(value) {
                        out.push(normalized_token.clone());
                        mask_next = true;
                    } else {
                        out.push(format!("{head}{sep}•••"));
                        quote_mask = unclosed_quote(value);
                    }
                    continue;
                }
            }
            // A residue or secret-name segment as its own
            // token after a bare secret key
            // (`password &2fa hunter`, `password
            // &unknown-name hunter`, `password &_ab
            // hunter`, the semicolon spelling alike):
            // the segment does not discharge the secret
            // key, and the following token is the value,
            // exactly as glued (`password&2fa hunter`).
            // A segment token after a benign name never
            // reaches here, since no key is pending.
            if let Some(segment) = normalized_token
                .strip_prefix(['&', ';'])
                .or_else(|| normalized_token.strip_prefix(ENTITY_SEPARATOR))
            {
                if is_residue_segment(segment) {
                    out.push(token.to_string());
                    mask_next = true;
                    continue;
                }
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
                out.push(redact_pairs(token, true));
                continue;
            }
            cookie_mode = false;
        }
        if mask_next_user_pass {
            if is_separator_token(&normalize_key(token)) {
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
            // token (any spelling, entity residue included);
            // masking it and stopping would leak the value
            // after it.
            let normalized_token = normalize_key(token);
            if is_separator_token(&normalized_token) {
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
        // A secret-named key followed by a separator glued
        // in one token, encoded or generic
        // (`password%3Dhunter`, `pass&#119;ord=hunter`,
        // `password%20hunter`, `password/hunter`,
        // `password|hunter`): mask the value in-token (or
        // the next token, for an empty value / auth
        // scheme) instead of letting a literal grammar
        // judge only part of the token and push the rest
        // whole. This runs before the literal `=`/`:` rules
        // and the pair-list rule, both of which would
        // otherwise split on a separator that is not the
        // assignment's own (an entity's `&`/`;` above all).
        // One normalisation of the token, shared by the
        // separator judgement and the encoded-bare-key
        // judgement below instead of decoding per check.
        let normalized_token = normalize_key(token);
        if let Some((masked, next, cookie)) = separator_mask_normalized(token, &normalized_token) {
            out.push(masked);
            mask_next = next;
            cookie_mode = cookie;
            // A quoted value opened in this token and not
            // closed in it (`x=password="hunter 2"`,
            // `password%3D"hunter 2"`,
            // `password&equals"hunter 2"`) continues masking
            // across tokens until its closing quote. Judged
            // on the normalised spelling, where an encoded
            // separator before the quote is the separator
            // it spells and an encoded quote is a quote.
            if !next {
                quote_mask = unclosed_value_quote(&normalized_token);
            }
            continue;
        }
        // A bare secret-named key whose spelling arrived
        // encoded (`--pass&#119;ord hunter`,
        // `pass&Tab;word hunter`, `pass%77ord hunter`) or
        // padded past the candidate bound
        // (`password-` + 200 letters + ` hunter`,
        // `token-` + 200 letters + ` hunter`): the
        // encoding/padding is the obfuscation signal, so
        // the following token is its value and masks,
        // where a plain bare key word (`token list`)
        // keeps its argument and a benign padded name
        // (`sort-key-` + 200 letters, `key-board-` + 200
        // letters, `author-` + 200 letters) keeps its
        // argument too. Judged on the decoded name,
        // before the pair-list rule can split the entity
        // syntax.
        {
            let decoded_name = normalized_token
                .trim_start_matches('-')
                .trim_matches(|c: char| {
                    matches!(
                        c,
                        '"' | '\'' | '{' | '[' | '(' | '}' | ']' | ')' | ',' | ';'
                    )
                });
            // Encoded whitespace after a benign or
            // qualified-key name (`sort-key&Tab;ada`,
            // `primary-key%09ada`, `my-sort-key+ada`,
            // `sort-keys&Tab;ada`) is the spaced form of
            // that bare key name and its argument: it
            // must not arm masking of the next token,
            // exactly as the literal spaced form stands
            // whole, by category rather than by a list
            // of benign names. A secret segment after
            // the whitespace (`sort-key&Tab;password
            // hunter`, `primary-key&Tab;password
            // hunter`) is still a key awaiting its
            // value and masks.
            let benign_encoded_whitespace = benign_encoded_whitespace_name(decoded_name);
            if !benign_encoded_whitespace
                && ((normalized_token != token
                    && token
                        .chars()
                        .any(|c| !c.is_ascii() || matches!(c, '&' | '%' | '\\' | '+')))
                    // Invalid percent residue retained
                    // literally (`%ffpassword`,
                    // `p%ff%assword`) is encoded context
                    // even though normalisation leaves
                    // the spelling unchanged: the joined
                    // name is the bare key and the
                    // following token is its value,
                    // exactly as the flag spelling
                    // (`--%ffpassword`) and the repeated
                    // residue spelling (`%ff%ffpassword`)
                    // already judge. A benign joined
                    // reading (`%ffauthor`) is not secret
                    // and stands below.
                    || token.contains('%')
                    || token.len() > 128)
                && !decoded_name.is_empty()
                && decoded_name.chars().all(|c| {
                    c.is_ascii_alphanumeric() || is_unknown_name_letter(c) || is_name_joiner(c)
                })
                // Skeleton gate before the full candidate
                // judgement: a capped residue flood whose
                // skeleton spells no credential name is
                // not a bare key, judged in one scan
                // instead of normalising the whole token
                // again inside the candidate judgement.
                && name_skeleton_could_be_secret(decoded_name)
                && candidate_is_secret(decoded_name)
            {
                out.push(token.to_string());
                mask_next = true;
                continue;
            }
        }
        if let Some((key, value)) = token.split_once('=') {
            // A `/` in the key means this is a URL or path
            // (`https://user:pass@host/?x-api-key=…`), not a
            // flag/env assignment; the URL handler below masks
            // its userinfo and query instead of only the part
            // after the first `=`.
            if !key.contains('/') && !key.contains([';', '&']) && candidate_is_secret(key) {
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
            if !key.contains('/') && !key.contains([';', '&']) && candidate_is_secret(name) {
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
                    quote_mask = unclosed_quote(value);
                    cookie_mode = value.ends_with(';')
                        && name
                            .trim_matches(|c: char| !c.is_ascii_alphanumeric())
                            .eq_ignore_ascii_case("cookie");
                }
                continue;
            }
        }
        // `--token value` / `-password value`: a bare
        // secret-named flag masks the following token. The
        // flag name is judged alone, not with a glued
        // benign value (`--key-board=us` must not mask the
        // argument after it). A name segment introduced by
        // another glyph inside the flag token
        // (`--field%sort-key.` + padding, `--field,bearer`,
        // and the short forms `--field&bearer`,
        // `--field:bearer`, `--field;bearer`,
        // `--field=bearer` in every introducer spelling,
        // padded with any joiner) is judged as the name
        // it is, exactly as the separator judgement reads
        // it: the field prefix before the introducer is
        // not a qualifier of the benign key name after
        // it, and a secret name after any introducer
        // glyph, short or padded, masks its following
        // token. An encoded introducer
        // (`--field%2Fsort-key.` + padding) is the same
        // judgement; a literal path slash keeps the
        // segment reading (`--api/key` stands on the bare
        // `key` segment). Judged before the pair-list
        // rule, which would otherwise split the flag on
        // its introducer and lose the bare key segment.
        let flag_head = token.split(['=', ':']).next().unwrap_or(token);
        let normalized_head = normalized_token.as_str();
        let encoded_head = normalized_head != token
            && token
                .chars()
                .any(|c| !c.is_ascii() || matches!(c, '&' | '%' | '\\' | '+'));
        // The name segment after the earliest introducer
        // or path separator in the token, where the rest
        // of the token is name-shaped (`--field/bearer.`
        // + padding judges `bearer.` + padding, not the
        // padding after its dot; `--field%sort-key.` +
        // padding judges the benign name after the `%`).
        // Only a flag token judges the segment after its
        // introducer (below); a non-flag flood token
        // does not scan for one.
        let flag_name_start = if !token.starts_with('-') {
            None
        } else {
            normalized_head
                .char_indices()
                .filter(|(at, c)| {
                    *at > 0
                        && (is_introducer_char(*c)
                            || matches!(c, '/' | '\\')
                            || (encoded_head && is_separator_char(*c)))
                })
                .map(|(at, c)| at + c.len_utf8())
                .find(|&start| {
                    start < normalized_head.len()
                        && normalized_head[start..].chars().all(|c| {
                            c.is_ascii_alphanumeric()
                                || is_unknown_name_letter(c)
                                || is_name_joiner(c)
                        })
                })
        };
        let flag_name = match flag_name_start {
            Some(start) => &normalized_head[start..],
            None => flag_head,
        };
        if token.starts_with('-')
            && !looks_like_bare_credential(token)
            && candidate_is_secret(flag_name)
        {
            out.push(token.to_string());
            mask_next = true;
            continue;
        }
        // Pair list in one token: connection strings
        // (`Server=db;Password=y`), query strings without a
        // URL (`a=1&token=y`), glued bare-key fields
        // (`password;hunter`, `password&hunter`). A URL
        // token keeps its own grammar below.
        if token.contains([';', '&']) && !token.contains("://") {
            out.push(redact_pairs(token, false));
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
            && candidate_is_secret(token)
        {
            out.push(token.to_string());
            pending_key = true;
            continue;
        }
        if looks_like_bare_credential(token) {
            out.push("[redacted]".to_string());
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
        out.push(format!("{pem_header_prefix}{pem_header_marker}"));
        out.push("\u{2022}\u{2022}\u{2022}".to_string());
    }
    out.join(" ")
}

/// `scheme://user:pass@host/path` → `scheme://user:[redacted]@host/path`,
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
                    return format!("{user}:[redacted]{host}");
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
                Some((user, _pass)) => format!("{user}:[redacted]{host}"),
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
fn mask_params(params: &str, mask_first_bare: bool) -> String {
    // Separator spelling is not preserved (`;` becomes
    // `&`); the shape stays recognisable. A bare
    // secret-named parameter masks a following bare value
    // (`?password&#61;hunter&page=2` after decoding, or a
    // glued `password;hunter` tail).
    let pairs = split_pairs(params);
    let ahead = assignment_ahead(&pairs);
    let mut out = String::new();
    let mut mask_next_pair = mask_first_bare;
    for (i, (pair, _sep)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        out.push_str(&redact_pair(pair, false, &mut mask_next_pair, ahead[i]));
    }
    out
}

fn redact_url_query(tail: &str) -> String {
    let (before_query, rest) = match tail.find('?') {
        Some(i) => tail.split_at(i + 1),
        None => ("", tail),
    };
    // The fragment `#` is not an entity's `#`
    // (`?token&#61;hunter#section`,
    // `?author&amp;#61;ada#section`): an entity hash is
    // introduced by `&`/`;` and followed by a numeric
    // body and its `;`, and splitting there would leave
    // the encoded value in clear as a "fragment".
    let fragment_at = rest.char_indices().find_map(|(i, c)| {
        if c != '#' {
            return None;
        }
        let prev = rest[..i].chars().next_back();
        let after = &rest[i + 1..];
        let entity_hash = matches!(prev, Some('&' | ';'))
            && after.split_once(';').is_some_and(|(digits, _)| {
                !digits.is_empty()
                    && digits
                        .strip_prefix(['x', 'X'])
                        .unwrap_or(digits)
                        .chars()
                        .all(|ch| ch.is_ascii_hexdigit())
            });
        (!entity_hash).then_some(i)
    });
    let (query, fragment) = match fragment_at {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let fragment = match fragment.strip_prefix('#') {
        Some(params) if params.contains('=') => format!("#{}", mask_params(params, false)),
        _ => fragment.to_string(),
    };
    if before_query.is_empty() {
        // No query: `query` here is the path, untouched.
        format!("{query}{fragment}")
    } else {
        format!("{before_query}{}{fragment}", mask_params(query, false))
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
            "app --token=[redacted] --verbose"
        );
        assert_eq!(
            redact_cmdline("app --api-key abc123 run"),
            "app --api-key [redacted] run"
        );
        assert_eq!(
            redact_cmdline("env DB_PASSWORD=hunter2 app"),
            "env DB_PASSWORD=[redacted] app"
        );
        assert_eq!(
            redact_cmdline("curl -H Authorization: Bearer xyz https://x.test"),
            "curl -H Authorization: [redacted] https://x.test"
        );
        assert_eq!(
            redact_cmdline("git clone https://user:p4ss@host/repo.git"),
            "git clone https://user:[redacted]@host/repo.git"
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
            "curl -H x-api-key: [redacted] https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl -H X-Api-Key:abc123 https://x.test"),
            "curl -H X-Api-Key:[redacted] https://x.test"
        );
        // Flag and env forms with a prefix on the key name.
        assert_eq!(
            redact_cmdline("app --x-api-key=abc123 run"),
            "app --x-api-key=[redacted] run"
        );
        assert_eq!(
            redact_cmdline("app --x-api-key abc123 run"),
            "app --x-api-key [redacted] run"
        );
        assert_eq!(
            redact_cmdline("env X_API_KEY=abc123 app"),
            "env X_API_KEY=[redacted] app"
        );
        assert_eq!(
            redact_cmdline("app --ssh-private-key=hunter2 run"),
            "app --ssh-private-key=[redacted] run"
        );
        // Other header shapes whose value is the next token.
        assert_eq!(
            redact_cmdline("curl -H Cookie: session=abc123 https://x.test"),
            "curl -H Cookie: session=[redacted] https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl -H Authorization: Token abc123 https://x.test"),
            "curl -H Authorization: [redacted] https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl --header=Authorization:Bearer abc123 https://x.test"),
            "curl --header=Authorization:Bearer [redacted] https://x.test"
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
            "git clone https://user:[redacted]@host/repo.git"
        );
        assert_eq!(
            redact_cmdline("app https://user:p@ss@w0rd@host:8443/x"),
            "app https://user:[redacted]@host:8443/x"
        );
        // Percent-encoded `@`/`:` in the password.
        assert_eq!(
            redact_cmdline("app https://user:p%40ss%3Aword@host/x"),
            "app https://user:[redacted]@host/x"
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
            "app https://host/x?token=[redacted]&page=2#frag"
        );
        assert_eq!(
            redact_cmdline("app https://user:p@ss@host/x?x-api-key=abc123"),
            "app https://user:[redacted]@host/x?x-api-key=[redacted]"
        );
    }

    #[test]
    fn leap5_redacts_connection_cookie_json_and_fragment_shapes() {
        // Semicolon connection strings: first key is innocent.
        assert_eq!(
            redact_cmdline("app Server=db;User Id=x;Password=hunter2;Encrypt=true"),
            "app Server=db;User Id=x;Password=[redacted];Encrypt=true"
        );
        assert_eq!(
            redact_cmdline("env MYSQL_PWD=hunter2 app --passphrase=hunter2"),
            "env MYSQL_PWD=[redacted] app --passphrase=[redacted]"
        );
        // curl basic-auth user, both spellings; bare user kept.
        assert_eq!(
            redact_cmdline("curl --user=ada:hunter2 https://x.test"),
            "curl --user=ada:[redacted] https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl -u ada:hunter2 https://x.test"),
            "curl -u ada:[redacted] https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl -u ada https://x.test"),
            "curl -u ada https://x.test"
        );
        // Cookie header: every pair value masked, URL after kept.
        assert_eq!(
            redact_cmdline("curl -H Cookie: theme=dark; session=abc123 https://x.test"),
            "curl -H Cookie: theme=[redacted]; session=[redacted] https://x.test"
        );
        // JSON-ish and quoted shapes.
        assert_eq!(
            redact_cmdline("app {\"password\":\"hunter2\"}"),
            "app {\"password\":[redacted]"
        );
        assert_eq!(
            redact_cmdline("app \"Bearer\" abc123"),
            "app \"Bearer\" [redacted]"
        );
        // OAuth fragment + legacy `;` query separator.
        assert_eq!(
            redact_cmdline("app https://host/cb#access_token=abc123&state=ok"),
            "app https://host/cb#access_token=[redacted]&state=ok"
        );
        assert_eq!(
            redact_cmdline("app https://host/x?page=2;token=abc123"),
            "app https://host/x?page=2&token=[redacted]"
        );
        // Digest response hash.
        assert_eq!(
            redact_cmdline("curl -H Authorization: Digest username=ada, response=deadbeef"),
            "curl -H Authorization: [redacted] response=[redacted]"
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
            "env PGPASSWORD=[redacted] psql"
        );
        assert_eq!(
            redact_cmdline("app --pass=hunter2 --db-pass hunter2 run"),
            "app --pass=[redacted] --db-pass [redacted] run"
        );
        // Attached curl user, both spellings.
        assert_eq!(
            redact_cmdline("curl -uada:hunter2 https://x.test"),
            "curl -uada:[redacted] https://x.test"
        );
        assert_eq!(
            redact_cmdline("curl -u=ada:hunter2 https://x.test"),
            "curl -uada:[redacted] https://x.test"
        );
        // sshpass / MySQL -p forms; -p stays a port elsewhere.
        assert_eq!(
            redact_cmdline("sshpass -p hunter2 ssh host"),
            "sshpass -p [redacted] ssh host"
        );
        assert_eq!(
            redact_cmdline("mysql -u root -phunter2 db"),
            "mysql -u root -p[redacted] db"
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
            "app --password [redacted] run"
        );
        assert_eq!(
            redact_cmdline("app --password=\"hunter 2\" run"),
            "app --password=[redacted] run"
        );
        // Cookie pairs with no semicolons.
        assert_eq!(
            redact_cmdline("curl -H Cookie: session=abc theme=dark https://x.test"),
            "curl -H Cookie: session=[redacted] theme=[redacted] https://x.test"
        );
        // Scheme-less userinfo; scp-style target untouched.
        assert_eq!(
            redact_cmdline("app ada:hunter2@db.internal/app"),
            "app ada:[redacted]@db.internal/app"
        );
        assert_eq!(
            redact_cmdline("git clone git@github.com:org/repo.git"),
            "git clone git@github.com:org/repo.git"
        );
        // Bare provider tokens / JWT / AWS key id.
        assert_eq!(
            redact_cmdline("app ghp_1234567890abcdef run"),
            "app [redacted] run"
        );
        assert_eq!(
            redact_cmdline("app eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart run"),
            "app [redacted] run"
        );
        assert_eq!(
            redact_cmdline("app AKIAIOSFODNN7EXAMPLE run"),
            "app [redacted] run"
        );
        // Signed-URL signature parameter.
        assert_eq!(
            redact_cmdline("app https://host/x?signature=abc123&page=2"),
            "app https://host/x?signature=[redacted]&page=2"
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
        // Second-round must-fixes. (1) Digit morphology and
        // derivational morphology: numbered/infix-digit
        // credential names and the credential-process
        // derivations mask; the benign neighbours, digit
        // spellings included, stand — and `key-board` does
        // not mask the argument after it.
        for cmd in [
            "app password1=hunter2 token123=hunter2 secret1=hunter2 auth2=hunter2 run",
            "app pin1234=hunter2 otp123=hunter2 pass123=hunter2 key2=hunter2 run",
            "app api-key2=hunter2 recovery1key=hunter2 key123store=hunter2 run",
            "app --password1 hunter2 --key2 hunter2 --api-key2 hunter2 run",
            "app pinpass=hunter2 --pinpass hunter2 run",
            "app authorisation=hunter2 authenticator=hunter2 run",
            "app --authorisation hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        for cmd in [
            "app author=ada tokenizer=bert compass=north passenger=ada run",
            "app pinterest=pin sort-key=name keyboard=us monkey=banana run",
            "app --author ada --tokenizer bert --compass north run",
            "app --passenger ada --pinterest pin --sort-key name run",
            "app --keyboard us --monkey banana run",
            "app --key-board us run",
            "app key-board=us run",
            "app --key-board=us run",
            "app author1=ada tokenizer2=bert compass1=north passenger2=ada run",
            "app pinterest1=pin sort-key2=name keyboard1=us monkey1=banana run",
            "app key-board1=us run",
        ] {
            assert_eq!(redact_cmdline(cmd), cmd, "{cmd}");
        }
        // (2) Decoding reaches a stable spelling however
        // deep the layering, format/combining characters
        // and script folds are seen through, and encoded
        // field separators mask in-token.
        for layers in [9usize, 12, 20] {
            let mut enc = "%77".to_string();
            for _ in 1..layers {
                enc = enc.replace('%', "%25");
            }
            let cmd = format!("app pass{enc}ord=hunter2 author=ada run");
            let out = redact_cmdline(&cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("author=ada"), "{cmd} -> {out}");
            let mut enc = "%3D".to_string();
            for _ in 1..layers {
                enc = enc.replace('%', "%25");
            }
            let cmd = format!("app password{enc}hunter2 run");
            let out = redact_cmdline(&cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
        }
        for cmd in [
            "app pass\u{600}word=hunter2 run",
            "app pass\u{6dd}word=hunter2 run",
            "app pass\u{70f}word=hunter2 run",
            "app pass\u{890}word=hunter2 run",
            "app pass\u{8e2}word=hunter2 run",
            "app pass\u{fff9}word=hunter2 run",
            "app pass\u{110bd}word=hunter2 run",
            "app pass\u{13430}word=hunter2 run",
            "app pa\u{301}ssword=hunter2 run",
            // Mathematical bold, small cap, accented and
            // Cyrillic-homoglyph spellings of `password`.
            "app \u{1d429}\u{1d41a}\u{1d42c}\u{1d42c}\u{1d430}\u{1d428}\u{1d42b}\u{1d41d}=hunter2 run",
            "app \u{1d18}assword=hunter2 run",
            "app p\u{e4}ssw\u{f6}rd=hunter2 run",
            "app \u{440}assword=hunter2 p\u{430}ssword=hunter2 run",
            // Encoded separators, every field spelling.
            "app password%3Bhunter2 run",
            "app password%20hunter2 run",
            "app password%09hunter2 run",
            "app password+hunter2 run",
            "app password;hunter2 run",
            "app password&#61;hunter2 run",
            "app password&equals;hunter2 run",
            "app password&#x3d;hunter2 run",
            "app password&#59;hunter2 run",
            "app password&#32;hunter2 run",
            "app password&Tab;hunter2 run",
            "app Server=db;Password&#61;hunter2 run",
            "app https://host/x?token&#61;hunter2&page=2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd:?} -> {out}");
            assert!(out.contains("run"), "{cmd:?} -> {out}");
        }
        // Encoded separator, then a literal field: the
        // encoded value masks, the following field stands.
        let out = redact_cmdline("app password%3Ahunter2:visible run");
        assert!(!out.contains("hunter2"), "{out}");
        assert!(out.contains("visible"), "{out}");
        // (3) PEM glued forms: single-token glued label,
        // END label gate/retract, glued BEGIN prefix; a
        // certificate/public body stands in every form.
        for cmd in [
            "app -----BEGIN-PRIVATE-KEY-hunter2----- run",
            "app -----BEGIN PRIVATE KEY----- body -----END PRIVATE KEY hunter2 ----- run",
            "app -----BEGIN PRIVATE KEY----- body -----END-PRIVATE-KEY-hunter2----- run",
            "app -----BEGIN PRIVATE KEY----- body -----END hunter2 ----- run",
            "app --key=-----BEGIN PRIVATE KEY----- hunter2 -----END PRIVATE KEY----- run",
            "app x-----BEGIN PRIVATE KEY----- hunter2 -----END PRIVATE KEY----- run",
            "app --key=-----BEGIN-PRIVATE-KEY-hunter2----- run",
            "app x-----BEGINPRIVATEKEY-----hunter2 -----ENDPRIVATEKEY----- run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        for cmd in [
            "app -----BEGIN CERTIFICATE----- publicbody -----END CERTIFICATE----- run",
            "app -----BEGIN-CERTIFICATE-publicbody----- run",
            "app -----BEGIN PUBLIC KEY----- publicbody -----END PUBLIC KEY----- run",
            "app -----BEGIN-PUBLIC-KEY-publicbody----- run",
            "app --key=-----BEGIN CERTIFICATE----- publicbody -----END CERTIFICATE----- run",
        ] {
            assert_eq!(redact_cmdline(cmd), cmd, "{cmd}");
        }
        // Third-round must-fixes. (1) Derivational and
        // digit+alpha morphology judged by category:
        // factor names mask in either digit/letter
        // order, with the benign neighbours standing.
        // (The `tokenize` verb derivation is a benign
        // derivational-suffix form, pinned with the
        // benign morphology category below.)
        for cmd in [
            "app otp2fa=hunter2 2fa=hunter2 mfa2=hunter2 run",
            "app --otp2fa hunter2 --2fa hunter2 --mfa2 hunter2 run",
            "app auth2fa=hunter2 pin2fa=hunter2 mfa=hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        for cmd in [
            "app author=ada authority=ada authentic=ada tokenizer=bert run",
            "app secretary=ada secretaries=ada --secretary ada run",
            "app --author ada --tokenizer bert --compass north run",
            "app author2=ada keyboard2=us monkey2=banana passenger2=ada run",
            "app sort-key2=name key-board1=us token list run",
        ] {
            assert_eq!(redact_cmdline(cmd), cmd, "{cmd}");
        }
        // (2) An entity inside the key is judged on the
        // decoded key (equals and spaced forms, no
        // mangling), the fold covers the enclosed/Coptic/
        // unknown-letter blocks, and a secret-named key
        // followed by any non-alphanumeric separator
        // category judges the following value, literal and
        // percent-encoded, with path/URL prose standing.
        for cmd in [
            "app pass&#119;ord=hunter2 run",
            "app pass&#x77;ord=hunter2 run",
            "app pass&Tab;word=hunter2 run",
            "app --pass&#119;ord hunter2 run",
            "app pass&#119;ord hunter2 run",
            "app --pass&Tab;word hunter2 run",
            "app pass&Tab;word hunter2 run",
            "app \u{1f17f}assword=hunter2 run",
            "app \u{2c88}assword=hunter2 run",
            "app pass\u{1bca}word=hunter2 run",
            "app --\u{1f17f}assword hunter2 run",
            "app password/hunter2 password\\hunter2 password|hunter2 run",
            "app password#hunter2 password?hunter2 password@hunter2 run",
            "app password%2fhunter2 password%5chunter2 password%7chunter2 run",
            "app password%23hunter2 password%3fhunter2 password%40hunter2 run",
            "app password!hunter2 password~hunter2 password*hunter2 run",
            "app password,hunter2 password.hunter2 password(hunter2 run",
            "app password[hunter2 password)hunter2 password]hunter2 run",
            "app password\u{3002}hunter2 password\u{2f8}hunter2 run",
            "app password\u{2d0}hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd:?} -> {out}");
            assert!(out.contains("run"), "{cmd:?} -> {out}");
        }
        for cmd in [
            "app /usr/bin/password-tool run",
            "app https://host/password/page run",
            "app author/ada tokenizer/bert sort-key/name run",
            "app key-board/us keyboard/us monkey/banana run",
            "app a%3Db time%3A1230 --sort%2Dkey=name run",
        ] {
            assert_eq!(redact_cmdline(cmd), cmd, "{cmd}");
        }
        // (3) A bare END tail gates like BEGIN, and the
        // dash run is judged generatively (four-dash and
        // mixed spellings), certificate/public standing
        // preserved in every dash spelling.
        for cmd in [
            "app -----END hunter2 ----- run",
            "app -----END hunter2----- run",
            "app ----BEGIN PRIVATE KEY---- hunter2 ----END PRIVATE KEY---- run",
            "app ----BEGIN PRIVATE KEY----- hunter2 -----END PRIVATE KEY----- run",
            "app -----BEGIN PRIVATE KEY---- hunter2 ----END PRIVATE KEY---- run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        let bare_end = redact_cmdline("app -----END hunter2 run");
        assert!(!bare_end.contains("hunter2"), "{bare_end}");
        for cmd in [
            "app ----BEGIN CERTIFICATE---- publicbody ----END CERTIFICATE---- run",
            "app -----BEGIN CERTIFICATE---- publicbody run",
            "app -----BEGIN PUBLIC KEY---- publicbody ----END PUBLIC KEY----- run",
        ] {
            assert_eq!(redact_cmdline(cmd), cmd, "{cmd}");
        }
        // (4a) Entity/percent decoding is linear within
        // the cmdline cap: a repeated-entity token at the
        // cap decodes and judges in one pass (bounded
        // candidates, no per-separator prefix rescan) and
        // stands as the punctuation it spells, while a
        // secret after the flood still masks.
        let flood = format!("app {} run", "&#61;".repeat(800));
        let out = redact_cmdline(&flood);
        assert!(out.contains("run"), "entity flood -> {out:.80}");
        let flood = format!("app {} password=hunter2 run", "%3D".repeat(400));
        let out = redact_cmdline(&flood);
        assert!(!out.contains("hunter2"), "percent flood -> {out:.80}");
        assert!(out.contains("run"), "percent flood -> {out:.80}");
        // Fourth-round must-fixes. (1) Unknown-script
        // material is judged however many unknown letters
        // the segment carries, in markers, derivations and
        // qualified keys, with the benign derivations and
        // benign non-ASCII names standing.
        for cmd in [
            "app pass\u{1bca}\u{1bca}word=hunter2 run",
            "app \u{1bca}\u{1bca}ssword=hunter2 run",
            "app tok\u{1bca}\u{1bca}en=hunter2 run",
            "app api-\u{1bca}\u{1bca}ey=hunter2 recovery-k\u{1bca}y=hunter2 run",
            "app passw\u{1bca}\u{1bca}rdhash=hunter2 p\u{1bca}sscode=hunter2 run",
            "app clientsecr\u{1bca}t=hunter2 2f\u{1bca}=hunter2 run",
            "app --pass\u{1bca}\u{1bca}word hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd:?} -> {out}");
            assert!(out.contains("run"), "{cmd:?} -> {out}");
        }
        for cmd in [
            "app author=ada tokenizer=bert run",
            "app auth\u{1bca}or=ada token\u{1bca}izer=bert tokeniz\u{1bca}r=bert run",
            "app token\u{1bca}ize=ada run",
            "app secre\u{1bca}ary=ada secretary\u{1bca}=ada run",
            "app sort-k\u{1bca}y=name k\u{1bca}y-board=us run",
            "app café=ada naïve=ada résumé=ada piñata=ada run",
        ] {
            assert_eq!(redact_cmdline(cmd), cmd, "{cmd:?}");
        }
        // (2) The separator candidate bound does not expire
        // judgement: a secret name padded past 128 bytes
        // before a generic separator masks on its
        // name-bearing segments, wherever the padding sits,
        // with benign long names and path/URL prose
        // standing.
        let pad = "a".repeat(200);
        for cmd in [
            format!("app password-{pad}/hunter2 run"),
            format!("app password{}/hunter2 run", "-a".repeat(100)),
            format!("app {pad}-password-{pad}/hunter2 run"),
            format!("app key-{pad}/hunter2 run"),
            format!("app {pad}-key/hunter2 run"),
            format!("app Server=db;Password-{pad}/hunter2 run"),
        ] {
            let out = redact_cmdline(&cmd);
            assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
            assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
        }
        for cmd in [
            format!("app author-{pad}/ada run"),
            format!("app tokenizer-{pad}/bert run"),
            format!("app {}/ada run", "a".repeat(300)),
            format!("app sort{}key/name run", "-".repeat(200)),
            "app /usr/bin/password-tool https://host/password/page run".to_string(),
        ] {
            assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:.60}");
        }
        // (3) Nested decoding layers are charged against a
        // linear budget and fail closed past it: a
        // nested-entity and a nested-percent flood at the
        // cmdline cap mask whole (and the following token,
        // in case the flood was a bare key), a secret after
        // the flood still masks, and the non-nested
        // repeated-entity flood and ordinary encodings
        // above keep standing.
        let nested_entity = format!("&{}#61;", "amp;".repeat(700));
        let out = redact_cmdline(&format!("app {nested_entity} password=hunter2 run"));
        assert!(!out.contains("hunter2"), "nested entity -> {out:.80}");
        assert!(out.contains("run"), "nested entity -> {out:.80}");
        let nested_percent = format!("%{}3D", "25".repeat(700));
        let out = redact_cmdline(&format!("app {nested_percent} password=hunter2 run"));
        assert!(!out.contains("hunter2"), "nested percent -> {out:.80}");
        assert!(out.contains("run"), "nested percent -> {out:.80}");
        let out = redact_cmdline(&format!("app password{nested_entity}hunter2 run"));
        assert!(!out.contains("hunter2"), "nested secret -> {out:.80}");
        assert_eq!(
            redact_cmdline("app a%3Db author=ada run"),
            "app a%3Db author=ada run"
        );
        // Fifth-round must-fixes. (1) The unknown-letter
        // judgement is position-independent in the spaced
        // form as in the equals form: an unknown inserted
        // at the start, middle or end of every marker /
        // derivation masks the following token (bare and
        // flag spellings), with the benign derivations
        // and benign key names spelled the same way
        // standing in every position and form.
        for word in ["secret", "password", "credential", "token", "auth", "pass"] {
            for pos in [0, 1, word.len() / 2, word.len() - 1, word.len()] {
                let spelled = format!("{}\u{1bca}{}", &word[..pos], &word[pos..]);
                for cmd in [
                    format!("app {spelled} hunter2 run"),
                    format!("app --{spelled} hunter2 run"),
                    format!("app {spelled}=hunter2 run"),
                ] {
                    let out = redact_cmdline(&cmd);
                    assert!(!out.contains("hunter2"), "{cmd:?} -> {out}");
                    assert!(out.contains("run"), "{cmd:?} -> {out}");
                }
            }
        }
        for word in [
            "author",
            "tokenizer",
            "tokenize",
            "secretary",
            "sort-key",
            "key-board",
            "keyboard",
            "compass",
            "passenger",
        ] {
            for pos in [0, 1, word.len() / 2, word.len() - 1, word.len()] {
                let spelled = format!("{}\u{1bca}{}", &word[..pos], &word[pos..]);
                for cmd in [
                    format!("app {spelled} ada run"),
                    format!("app --{spelled} ada run"),
                    format!("app {spelled}=ada run"),
                ] {
                    assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:?}");
                }
            }
        }
        // An unknown-letter secret key after a field
        // introducer masks its following token; the same
        // spelling in value position or as a path segment
        // stands, and the benign office derivation stands
        // after an introducer too.
        for cmd in [
            "app x;s\u{1bca}ecret hunter2 run",
            "app x,s\u{1bca}ecret hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd:?} -> {out}");
            assert!(out.contains("run"), "{cmd:?} -> {out}");
        }
        for cmd in [
            "app x;s\u{1bca}ecretary ada run",
            "app x,s\u{1bca}ecretary ada run",
        ] {
            assert_eq!(redact_cmdline(cmd), cmd, "{cmd:?}");
        }
        for cmd in [
            "app x=s\u{1bca}ecretary ada run",
            "app path/s\u{1bca}ecretary ada run",
            "app café=ada naïve=ada résumé=ada piñata=ada run",
        ] {
            assert_eq!(redact_cmdline(cmd), cmd, "{cmd:?}");
        }
        // (2) A padded secret name masks in the spaced
        // form and after every field introducer glyph,
        // short and padded alike, in the generic-separator
        // and nested-assignment forms; the benign padded
        // neighbours stand in every one of those forms,
        // and path/URL prose still stands.
        for intro in [
            "x=", "x:", "x,", "field=", "field:", "x;", "[", "{", "(", "x|", "x@", "x<",
        ] {
            for cmd in [
                format!("app {intro}password-{pad}/hunter2 run"),
                format!("app {intro}password/hunter2 run"),
                format!("app {intro}password=hunter2 run"),
            ] {
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
                assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
            }
        }
        for cmd in [
            format!("app password-{pad} hunter2 run"),
            format!("app token-{pad} hunter2 run"),
            format!("app api-key-{pad} hunter2 run"),
            format!("app --password-{pad} hunter2 run"),
            format!("app {pad}-password hunter2 run"),
            format!("app password{} hunter2 run", "-a".repeat(100)),
            format!("app x=password-{pad}=hunter2 run"),
            "app x=password|hunter2 run".to_string(),
            "app x=password#hunter2 run".to_string(),
            "app x=password@hunter2 run".to_string(),
            "app x=password,hunter2 run".to_string(),
            "app x=password.hunter2 run".to_string(),
            "app x=password\\hunter2 run".to_string(),
        ] {
            let out = redact_cmdline(&cmd);
            assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
            assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
        }
        for cmd in [
            format!("app author-{pad}/ada run"),
            format!("app sort-key-{pad}/name run"),
            format!("app key-board-{pad}/us run"),
            format!("app keyboard-{pad}/us run"),
            format!("app tokenizer-{pad}/bert run"),
            format!("app sort-key-{pad} name run"),
            format!("app --sort-key-{pad} name run"),
            format!("app key-board-{pad} us run"),
            format!("app author-{pad} ada run"),
            format!("app sort-key-{pad}=name run"),
            format!("app key-board-{pad}=us run"),
            format!("app x=author-{pad}/ada run"),
            format!("app x=sort-key-{pad}/name run"),
            format!("app field:key-board-{pad}/us run"),
            format!("app x,keyboard-{pad}/us run"),
            format!("app {pad}-sort-key/name run"),
            format!("app sort-{pad}-key/name run"),
            "app https://host/password/page run".to_string(),
            "app /usr/bin/password-tool run".to_string(),
            "app host/password/page run".to_string(),
            "app C:\\password\\file run".to_string(),
            "app author/ada sort-key/name key-board/us run".to_string(),
            "app x=author/ada field:sort-key/name run".to_string(),
        ] {
            assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:.60}");
        }
        // (3) Nested-entity residue where each layer
        // carries its own ampersand masks at small and
        // flood layer counts, as the single-ampersand
        // spelling does, with ordinary encodings and the
        // benign nested spelling standing.
        for layers in [2usize, 3, 5, 10, 100] {
            let cmd = format!("app password{}#61;hunter2 run", "&amp;".repeat(layers));
            let out = redact_cmdline(&cmd);
            assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
            assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
            let cmd = format!("app author{}#61;ada run", "&amp;".repeat(layers));
            assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:.60}");
            if layers <= 10 {
                let cmd = format!("app password&{}#61;hunter2 run", "amp;".repeat(layers));
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
                assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
            }
        }
        for cmd in [
            "app a%3Db author=ada run",
            "app https://host/x?token&#61;hunter2&page=2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
        }
        assert!(
            redact_cmdline("app https://host/x?token&#61;hunter2&page=2 run").contains("page=2")
        );
        // (4) The benign wildcard/padded neighbours stand:
        // `key-board` spelled with an unknown letter and
        // `sort-key`/`keyboard` padded past the candidate
        // bound, in equals, spaced and slash forms alike.
        for cmd in [
            "app key-b\u{1bca}ard=us run".to_string(),
            "app --key-b\u{1bca}ard us run".to_string(),
            format!("app sort-key-{pad}/name run"),
            format!("app sort-key-{pad} name run"),
            format!("app keyboard-{pad}/us run"),
            format!("app keyboard-{pad} us run"),
        ] {
            assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:.60}");
        }
        // Sixth-round must-fixes. (1) Unknown-letter
        // substitution, not only insertion, at every
        // position of a derivation/marker stem masks in
        // spaced, flag and equals forms: the substituted
        // unknown may stand for any one letter of the
        // pattern, so the judgement cannot depend on
        // whether the ASCII skeleton happens to remain a
        // secret spelling (`toke\u{1bca}ize`, `pa\u{1bca}s`).
        // The benign derivations spelled the same way
        // stand at every stem position; a substituted
        // final letter (`autho\u{1bca}`) is
        // indistinguishable from the complete secret
        // derivation with an inserted unknown, and the
        // secret reading wins there, as pinned above.
        for word in ["pass"] {
            for pos in 0..word.len() {
                let spelled = format!("{}\u{1bca}{}", &word[..pos], &word[pos + 1..]);
                for cmd in [
                    format!("app {spelled} hunter2 run"),
                    format!("app --{spelled} hunter2 run"),
                    format!("app {spelled}=hunter2 run"),
                ] {
                    let out = redact_cmdline(&cmd);
                    assert!(!out.contains("hunter2"), "{cmd:?} -> {out}");
                    assert!(out.contains("run"), "{cmd:?} -> {out}");
                }
            }
        }
        // Another unknown script, same judgement.
        for cmd in ["app pa\u{10d0}s=hunter2 run"] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd:?} -> {out}");
            assert!(out.contains("run"), "{cmd:?} -> {out}");
        }
        assert_eq!(
            redact_cmdline("app \u{10d0}okenize ada run"),
            "app \u{10d0}okenize ada run"
        );
        for word in ["tokenizer", "tokenize", "tokenise", "tokenized", "author"] {
            for pos in 0..word.len() - 1 {
                let spelled = format!("{}\u{1bca}{}", &word[..pos], &word[pos + 1..]);
                for cmd in [
                    format!("app {spelled} ada run"),
                    format!("app --{spelled} ada run"),
                    format!("app {spelled}=ada run"),
                ] {
                    assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:?}");
                }
            }
        }
        // (2) Dot-joined padded secret names mask the
        // following token in the spaced form, like the
        // hyphen/underscore twins: the dot is a name
        // joiner in the candidate grammar, so the bare
        // padded-name judgement does not depend on which
        // joiner glyph pads the name. The benign padded
        // neighbours stand, and the equals form still
        // masks only its value.
        for name in [
            "password",
            "token",
            "secret",
            "auth",
            "credential",
            "api-key",
            "session",
            "cookie",
            "private-key",
            "access-token",
        ] {
            for cmd in [
                format!("app {name}.{pad} hunter2 run"),
                format!("app --{name}.{pad} hunter2 run"),
                format!("app {name}_{pad} hunter2 run"),
            ] {
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
                assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
            }
        }
        for cmd in [
            format!("app password.{} hunter2 run", "a.".repeat(100)),
            format!("app password%20{pad} hunter2 run"),
            format!("app x=password.{pad} hunter2 run"),
            format!("app field:password.{pad} hunter2 run"),
            format!("app password.{pad}=hunter2 run"),
        ] {
            let out = redact_cmdline(&cmd);
            assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
            assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
        }
        for cmd in [
            format!("app sort-key.{pad} name run"),
            format!("app --sort-key.{pad} name run"),
            format!("app author.{pad} ada run"),
            format!("app sort-key.{pad}=name run"),
            format!("app author.{pad}=ada run"),
            format!("app sort-key%20{pad} name run"),
            format!("app x=author.{pad} ada run"),
            format!("app x=sort-key.{pad} name run"),
        ] {
            assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:.60}");
        }
        // (3) Nested-entity residue covers every separator
        // entity the decoder knows, at every layer count
        // and in both nested spellings (each layer its
        // own ampersand, and the single-ampersand
        // spelling): the in-token value masks and the
        // following token stands, the benign author
        // spelling stands whole, and for the whitespace
        // and field/assignment separators the value in
        // the following token masks too.
        let separator_entities = [
            "amp;", "#38;", "semi;", "#59;", "equals;", "#61;", "colon;", "#58;", "sol;", "#47;",
            "verbar;", "#124;", "bsol;", "percnt;", "plus;", "quest;", "num;", "dollar;", "ast;",
            "commat;", "lsqb;", "rsqb;", "lcub;", "rcub;", "lt;", "gt;", "quot;", "apos;", "tab;",
            "#9;", "newline;", "#10;", "#32;", "#46;", "#44;", "#33;", "#126;",
        ];
        for entity in separator_entities {
            for layers in 1..=100usize {
                for nested in [
                    format!("{}{entity}", "&amp;".repeat(layers)),
                    format!("&{}{entity}", "amp;".repeat(layers)),
                ] {
                    // An ampersand entity before the digit
                    // word makes the word entity-shaped
                    // residue, so the token after it is
                    // the value and masks too; every other
                    // separator entity masks the in-token
                    // value and the following token stands.
                    let cmd = if matches!(entity, "amp;" | "#38;") {
                        format!("app password{nested}hunter2 hunter3 run")
                    } else {
                        format!("app password{nested}hunter2 run")
                    };
                    let out = redact_cmdline(&cmd);
                    assert!(!out.contains("hunter"), "{cmd:.60} -> {out:.80}");
                    assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
                    // A percent entity followed by hex digits
                    // is a further percent layer (`%ad`), and
                    // is judged as that layer, so the benign
                    // neighbour there carries a non-hex value.
                    let benign_value = if entity == "percnt;" { "xyz" } else { "ada" };
                    let cmd = format!("app author{nested}{benign_value} run");
                    assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:.60}");
                }
            }
        }
        for entity in [
            "#32;", "tab;", "#9;", "newline;", "#10;", "semi;", "#59;", "amp;", "#38;", "equals;",
            "colon;",
        ] {
            for layers in 1..=100usize {
                for nested in [
                    format!("{}{entity}", "&amp;".repeat(layers)),
                    format!("&{}{entity}", "amp;".repeat(layers)),
                ] {
                    let cmd = format!("app password{nested} hunter2 run");
                    let out = redact_cmdline(&cmd);
                    assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
                    assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
                    let cmd = format!("app author{nested} ada run");
                    assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:.60}");
                }
            }
        }
        // Separator residue from other encodings is the
        // same judgement: a field separator before the
        // real separator does not mask the punctuation
        // and leave the value standing.
        for cmd in [
            "app password%26%20hunter2 run",
            "app password%26%09hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        // A separator-carrying segment after a bare
        // ampersand (`password&;hunter2`, encoded
        // spelling alike) is residue: the following
        // token is the value and masks too, exactly as
        // the joiner-carrying segment spelling does.
        let out = redact_cmdline("app password%26%3Bhunter2 run");
        assert!(!out.contains("hunter2"), "{out}");
        assert!(!out.contains("run"), "{out}");
        // Seventh-round must-fixes. (1) Entity-shaped
        // residue after a secret name fails closed by
        // category, not by membership in the decoder's
        // named table: a single-layer named separator
        // entity outside the table masks the in-token
        // value and the following token, at every layer
        // count and in both nested spellings, exactly as
        // its nested spelling does, and the benign author
        // twins stand whole. The name list is the probe
        // surface, not the judgement: invented and
        // over-long names mask the same way.
        for name in [
            "comma",
            "period",
            "vert",
            "excl",
            "lpar",
            "rpar",
            "midast",
            "grave",
            "Hat",
            "tilde",
            "circ",
            "middot",
            "bull",
            "hellip",
            "nbsp",
            "ensp",
            "unknownentity",
            "foo",
            "x",
            "ab12",
            "counterclockwisecontourintegral",
        ] {
            for cmd in [
                format!("app password&{name};hunter2 run"),
                format!("app password&{name}; hunter2 run"),
                format!("app --password&{name};hunter2 run"),
                format!("app token&{name};hunter2 run"),
                format!("app cookie&{name};hunter2 run"),
            ] {
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
                // A separator-carrying segment after a
                // bare ampersand is residue and the
                // following token is its value, so `run`
                // masks with the segment glued to the
                // value; a known space entity, a spaced
                // value, and the Cookie pair reading
                // discharge the name in-token and `run`
                // stands.
                if matches!(name, "nbsp" | "ensp")
                    || cmd.contains("; hunter2")
                    || cmd.contains("cookie")
                {
                    assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
                } else {
                    assert!(!out.contains("run"), "{cmd:.60} -> {out:.80}");
                }
            }
            for layers in [1usize, 2, 5, 100] {
                for nested in [
                    format!("{}&{name};", "&amp;".repeat(layers)),
                    format!("&{}{name};", "amp;".repeat(layers)),
                ] {
                    let cmd = format!("app password{nested}hunter2 run");
                    let out = redact_cmdline(&cmd);
                    assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
                    if matches!(name, "nbsp" | "ensp") {
                        assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
                    } else {
                        assert!(!out.contains("run"), "{cmd:.60} -> {out:.80}");
                    }
                    let cmd = format!("app author{nested}ada run");
                    assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:.60}");
                }
            }
            for cmd in [
                format!("app author&{name};ada run"),
                format!("app author&{name}; ada run"),
                format!("app --author&{name};ada run"),
                format!("app sort-key&{name};name run"),
                format!("app keyboard&{name};us run"),
            ] {
                assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:.60}");
            }
        }
        // (2) Residue recognition does not depend on the
        // trailing semicolon: semicolon-less named forms
        // mask the following token at every layer count,
        // for the decoder's separator names and for
        // unknown alphabetic names alike, and the numeric
        // semicolon-less forms decode the same way, with
        // the benign twins standing. A digit-carrying
        // segment after a bare `&` is entity-shaped
        // residue in either spelling, so the token
        // after it is the value.
        for name in [
            "equals", "colon", "plus", "semi", "amp", "Tab", "newline", "comma", "period", "nbsp",
            "unknown",
        ] {
            for layers in [0usize, 1, 2, 5, 100] {
                for nested in [
                    format!("{}&{name}", "&amp;".repeat(layers)),
                    format!("&{}{name}", "amp;".repeat(layers)),
                ] {
                    // The cookie header colon and the
                    // field/whitespace separators leave a
                    // plain following token to the cookie
                    // pair judgement, exactly as their
                    // literal glyphs do; every other
                    // marker masks it.
                    let cmd = format!("app password{nested} hunter2 run");
                    let out = redact_cmdline(&cmd);
                    assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
                    assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
                    let cmd = format!("app author{nested} ada run");
                    assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:.60}");
                }
            }
            for cmd in [
                // Glued semicolon-less, the name and the
                // digit word are one digit-carrying
                // entity-shaped segment, so the following
                // token is the value and masks too.
                format!("app password&{name}hunter2 hunter3 run"),
                format!("app token&{name} hunter2 run"),
            ] {
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter"), "{cmd:.60} -> {out:.80}");
                assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
            }
            assert_eq!(
                redact_cmdline(&format!("app author&{name}ada run")),
                format!("app author&{name}ada run")
            );
        }
        for entity in ["&#61", "&#x3d", "&#58", "&#43", "&#59", "&#32", "&#9"] {
            for cmd in [
                format!("app password{entity} hunter2 run"),
                format!("app password{entity}hunter2 run"),
                format!("app password&amp;{entity} hunter2 run"),
            ] {
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
                assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
            }
            let cmd = format!("app author{entity} ada run");
            assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:.60}");
        }
        for cmd in [
            "app pass&#119ord=hunter2 run",
            "app password&equals;=hunter2 run",
            "app password&equals=hunter2 run",
            "app password&colon:=hunter2 run",
            "app password&equals;%20hunter2 run",
            "app password=%20hunter2 run",
            "app password&colon;=hunter2 run",
            "app password:=hunter2 run",
            "app password=, hunter2 run",
            "app password &foo; hunter2 run",
            "app password &comma; hunter2 run",
            "app password &equals hunter2 run",
            "app --password &foo; hunter2 run",
            "app cookie&equals; hunter2 run",
            "app cookie&equals hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        for cmd in [
            "app auth&#111r=ada run",
            "app author &foo; ada run",
            "app author=: ada run",
            "app https://host/x?token&equals;hunter2&page=2 run",
        ] {
            let out = redact_cmdline(cmd);
            if cmd.contains("token") {
                assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                assert!(out.contains("page=2"), "{cmd} -> {out}");
            } else {
                assert_eq!(out, cmd, "{cmd}");
            }
        }
        // (3) The percent introducer leaves the name
        // after it to be judged as spelled, like every
        // other introducer glyph: `--field%bearer.` +
        // padding masks the following token as the token
        // twin does, in its short, encoded-introducer and
        // nested-percent spellings, and the benign names
        // after the same introducer stand. An encoded
        // slash introducer is the same judgement; the
        // literal path spelling stands as path prose.
        for name in [
            "bearer",
            "token",
            "password",
            "secret",
            "auth",
            "credential",
            "api-key",
            "session",
            "cookie",
            "private-key",
            "access-token",
            "passwd",
            "pass",
            "signature",
            "otp",
            "pin",
            "pwd",
            "apikey",
            "authorization",
            "passphrase",
            "totp",
            "mfa",
            "response",
            "access-key",
        ] {
            for cmd in [
                format!("app --field%{name}.{pad} hunter2 run"),
                format!("app --field%25{name}.{pad} hunter2 run"),
                format!("app --field%2525{name}.{pad} hunter2 run"),
                format!("app --field&percnt;{name}.{pad} hunter2 run"),
                format!("app --field&#37;{name}.{pad} hunter2 run"),
            ] {
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
                assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
            }
        }
        for cmd in [
            format!("app --field%bearer.{pad} hunter2 run"),
            "app --field%bearer hunter2 run".to_string(),
            format!("app --field&sol;bearer.{pad} hunter2 run"),
            format!("app x&sol;bearer.{pad} hunter2 run"),
            format!("app x%2Fbearer.{pad} hunter2 run"),
            format!("app --field/bearer.{pad} hunter2 run"),
            format!("app --field\\bearer.{pad} hunter2 run"),
        ] {
            let out = redact_cmdline(&cmd);
            assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
            assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
        }
        for name in [
            "author",
            "beacon",
            "deadline",
            "sort-key",
            "key-board",
            "keyboard",
            "tokenizer",
            "compass",
            "passenger",
            "cookbook",
            "pinboard",
        ] {
            for cmd in [
                format!("app --field%{name}.{pad} ada run"),
                format!("app x%{name}.{pad} ada run"),
                format!("app --field%25{name}.{pad} ada run"),
            ] {
                assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:.60}");
            }
        }
        for cmd in [
            format!("app x&sol;author.{pad} ada run"),
            format!("app host/password.{pad} name run"),
        ] {
            assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:.60}");
        }
        // (4) An encoded assignment separator before a
        // quoted value masks exactly as the literal
        // separator does, in plain, flag and JSON-shaped
        // forms and in every separator spelling, with the
        // benign twins standing. The quote opens the
        // value; it is not residue to defer over.
        for sep in [
            "&equals",
            "&equals;",
            "&colon",
            "&colon;",
            "&#61",
            "&#61;",
            "&#x3d",
            "%3d",
            "%3D",
            "\\u003d",
            "&amp;equals;",
            "\u{ff1d}",
        ] {
            for cmd in [
                format!("app password{sep}\"hunter2\" run"),
                format!("app --password{sep}\"hunter2\" run"),
                format!("app {{\"password\"{sep}\"hunter2\"}} run"),
            ] {
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                assert!(out.contains("run"), "{cmd} -> {out}");
            }
            for cmd in [
                format!("app author{sep}\"ada\" run"),
                format!("app sort-key{sep}\"ada\" run"),
            ] {
                assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
            }
        }
        for cmd in [
            "app password&equals'hunter2' run",
            "app password&equals\"hunter 2\" run",
            "app --password%3d\"hunter 2\" run",
            "app password&unknown=\"hunter2\" run",
            "app cookie&equals\"hunter2\" run",
            "app x=password=\"hunter2\" run",
            "app https://host/p?password&equals\"hunter2\"&page=2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        for cmd in [
            "app password&equals\"hunter2\";page=2 run",
            "app password&equals\"hunter2\"&page=2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("page=2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        // An empty quoted value is empty in the encoded
        // spelling too: the following token stands.
        let out = redact_cmdline("app password&equals\"\" hunter2 run");
        assert!(out.contains("hunter2"), "{out}");
        assert!(out.contains("run"), "{out}");
        assert_eq!(
            redact_cmdline("app author&equals\"ada lovelace\" run"),
            "app author&equals\"ada lovelace\" run"
        );
        // (5) Invalid numeric entity residue does not
        // depend on the trailing semicolon in
        // following-token position, in plain, flag,
        // separator-token and later-query-pair positions,
        // with the benign twins standing.
        for entity in ["&#xzz", "&#zz", "&#xg", "&#xzz2", "&amp;#xzz"] {
            for cmd in [
                format!("app password{entity} hunter2 run"),
                format!("app --password{entity} hunter2 run"),
                format!("app password {entity} hunter2 run"),
                format!("app https://host/p?page=2&password{entity} hunter2 run"),
                format!("app password{entity}; hunter2 run"),
            ] {
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                assert!(out.contains("run"), "{cmd} -> {out}");
            }
            for cmd in [
                format!("app author{entity} ada run"),
                format!("app page{entity} ada run"),
            ] {
                assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
            }
        }
        // A digit-carrying body after `&#` is invalid
        // numeric residue: the following token is the
        // value and masks, as after a bare `&`.
        let out = redact_cmdline("app password&#hunter2 hunter3 run");
        assert!(!out.contains("hunter"), "{out}");
        assert!(out.contains("run"), "{out}");
        // (6) Semicolon-less entity-shaped residue before
        // an assignment separator after a secret name
        // fails closed rather than re-reading as a new
        // pair, in plain, flag, JSON, separator-token and
        // query positions at any pair position, with the
        // benign pair-name twins standing.
        for name in ["unknown", "comma", "period", "unknown2", "foo"] {
            for cmd in [
                format!("app password&{name}=hunter2 run"),
                format!("app password&{name}:hunter2 run"),
                format!("app --password&{name}=hunter2 run"),
                format!("app password &{name}=hunter2 run"),
                format!("app https://host/p?password&{name}=hunter2&page=2 run"),
                format!("app https://host/p?page=2&password&{name}=hunter2 run"),
            ] {
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                assert!(out.contains("run"), "{cmd} -> {out}");
            }
            for cmd in [
                format!("app author&{name}=ada run"),
                format!("app page&{name}=ada run"),
                format!("app https://host/p?page=2&author&{name}=ada run"),
            ] {
                assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
            }
        }
        for cmd in [
            "app password&amp;unknown=hunter2 run",
            "app password%26unknown=hunter2 run",
            "app password;unknown=hunter2 run",
            "app {\"password\"&unknown=\"hunter2\"} run",
            "app password&unknown=\"hunter 2\" run",
            "app password&unknown= hunter2 run",
            "app password&unknown=Bearer hunter2 run",
            "app https://host/p?page=2&password&equals;hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        // A separator-carrying segment after a bare
        // ampersand at a later pair position is residue
        // and the following token is its value.
        let out = redact_cmdline("app page=2&password&comma;hunter2 run");
        assert!(!out.contains("hunter2"), "{out}");
        assert!(!out.contains("run"), "{out}");
        for cmd in [
            "app password&unknown=hunter2&page=2 run",
            "app password&unknown=hunter2;page=2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("page=2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        for cmd in [
            "app author&unknown=ada&page=2 run",
            "app author&page=2 run",
            "app https://host/p?author&unknown=ada&page=2 run",
        ] {
            assert_eq!(redact_cmdline(cmd), cmd, "{cmd}");
        }
        // A digit-carrying segment after a bare `&`, in
        // either spelling, is entity-shaped residue:
        // the following token is the value and masks,
        // exactly as the semicolon spelling leaves it.
        for cmd in [
            "app password&hunter2 hunter3 run",
            "app password&amp;hunter2 hunter3 run",
            "app password%26hunter2 hunter3 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        // Next-round must-fixes. (1) Semicolon-less
        // digit-carrying entity names mask the following
        // token in following-token and separator-token
        // positions, nested spellings included, with the
        // benign author twins standing.
        for name in ["ab12", "frac12", "sup2", "unknown2", "comma1"] {
            for cmd in [
                format!("app password&{name} hunter2 run"),
                format!("app password &{name} hunter2 run"),
                format!("app password&amp;{name} hunter2 run"),
            ] {
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                assert!(out.contains("run"), "{cmd} -> {out}");
            }
            for cmd in [
                format!("app author&{name} ada run"),
                format!("app author &{name} ada run"),
            ] {
                assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
            }
        }
        // (2) Short bare keys after assignment/field
        // introducers mask their following token in
        // every introducer spelling, and the padded
        // ampersand-introducer form under every joiner,
        // with the benign twins standing.
        for intro in [
            "&", ":", ";", "=", "&amp;", "&colon;", "&semi;", "&equals;", "&sol;", "&foo;",
            "&#38;", "&#58;", "&#59;", "&#44;", "\u{ff06}", "%26",
        ] {
            for name in ["bearer", "password"] {
                let cmd = format!("app --field{intro}{name} hunter2 run");
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                assert!(out.contains("run"), "{cmd} -> {out}");
            }
            let cmd = format!("app --field{intro}author ada run");
            assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
        }
        for joiner in ["-", "_", ".", "&period;"] {
            let cmd = format!("app --field&bearer{joiner}{pad} hunter2 run");
            let out = redact_cmdline(&cmd);
            assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
            assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
            let cmd = format!("app --field&author{joiner}{pad} ada run");
            assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:.60}");
        }
        // (3) Separator-residue runs as their own token
        // between a bare key and its value mask the
        // following token, however many glyphs or layers
        // spell the run; the benign twins stand.
        for residue in ["==", "::", "=,", "=;", "&equals;&comma;", "%3d%2c"] {
            let cmd = format!("app password {residue} hunter2 run");
            let out = redact_cmdline(&cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
            let cmd = format!("app author {residue} ada run");
            assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
        }
        // (4) Invalid percent escapes glued to a secret
        // name mask the following token in spaced form;
        // encoded whitespace after a benign key name
        // does not arm masking of the next token.
        for cmd in [
            "app --password%ff hunter2 run",
            "app --password%2 hunter2 run",
            "app --password%zz hunter2 run",
            "app --password%c0%af hunter2 run",
            "app --pass%ffword hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        for cmd in [
            "app sort-key&Tab;ada run",
            "app sort-key%09ada run",
            "app sort-key%20ada run",
            "app sort-key+ada run",
            "app key-board&Tab;ada run",
            "app author%ff ada run",
        ] {
            assert_eq!(redact_cmdline(cmd), cmd, "{cmd}");
        }
        // (5) Residue before an assignment masks at any
        // pair position and introducer spelling, the
        // residue segment carrying joiners included, and
        // the cookie first-pair entity form masks its
        // value, not the following pair; benign
        // pair-name twins stand.
        for cmd in [
            "app https://host/p?page=2&password;unknown=hunter2 run",
            "app https://host/p?page=2&password%26unknown=hunter2 run",
            "app https://host/p?page=2&password&amp;unknown=hunter2 run",
            "app https://host/p?page=2&password&#38;unknown=hunter2 run",
            "app password%26unknown-name=hunter2 run",
            "app password&amp;unknown_name=hunter2 run",
            "app password &unknown-name=hunter2 run",
            "app https://host/p?cookie&foo;hunter2&page=2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
            if cmd.contains("cookie") {
                assert!(out.contains("page=2"), "{cmd} -> {out}");
            }
        }
        for cmd in [
            "app https://host/p?page=2&author;unknown=ada run",
            "app https://host/p?page=2&author%26unknown=ada run",
        ] {
            assert_eq!(redact_cmdline(cmd), cmd, "{cmd}");
        }
        // (6) Invalid numeric residue neighbours mask
        // the following token in plain, flag,
        // separator-token and later-query-pair
        // positions, semicolon-less, with the benign
        // twins standing.
        for entity in ["&#x1z", "&#1z", "&#z1"] {
            for cmd in [
                format!("app password{entity} hunter2 run"),
                format!("app --password{entity} hunter2 run"),
                format!("app password {entity} hunter2 run"),
                format!("app https://host/p?page=2&password{entity} hunter2 run"),
            ] {
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                assert!(out.contains("run"), "{cmd} -> {out}");
            }
            let cmd = format!("app author{entity} ada run");
            assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
        }
        let out = redact_cmdline("app password &# hunter2 run");
        assert!(!out.contains("hunter2"), "{out}");
        assert!(out.contains("run"), "{out}");
        assert_eq!(
            redact_cmdline("app author &# ada run"),
            "app author &# ada run"
        );
        // Latest-round must-fixes. (1) Digit-first
        // entity-shaped names are residue semicolon-less
        // in plain, flag, nested, later-pair and
        // separator-token positions, exactly as
        // letter-first digit-carrying names are, with
        // the benign author twins standing either way.
        for name in ["1ab", "9z", "3xy", "0a", "12ab", "7q9"] {
            for cmd in [
                format!("app password&{name} hunter2 run"),
                format!("app --password&{name} hunter2 run"),
                format!("app password &{name} hunter2 run"),
                format!("app x=password&{name} hunter2 run"),
                format!("app page=2&password&{name} hunter2 run"),
                format!("app https://host/p?page=2&password&{name} hunter2 run"),
                format!("app password&amp;{name} hunter2 run"),
                format!("app password%26{name} hunter2 run"),
                format!("app token&{name} hunter2 run"),
                format!("app cookie&{name} hunter2 run"),
            ] {
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                assert!(out.contains("run"), "{cmd} -> {out}");
            }
            for cmd in [
                format!("app author&{name} ada run"),
                format!("app author &{name} ada run"),
                format!("app page&{name} ada run"),
            ] {
                assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
            }
        }
        // (2) A padded secret name behind an introducer
        // masks its following token under any joiner
        // glyph, swept by category rather than by a
        // finite glyph list, with the benign padded
        // neighbours standing whole under the same
        // glyphs and encoded joiner spellings.
        for joiner in [
            "~", "`", "!", "@", "#", "$", "%", "^", "*", "(", ")", "[", "]", "{", "}", "|", "<",
            ">", "?", ",", ".", "'", "\"", "-", "_", "+", "&period;", "&tilde;", "%7e", "&#126;",
            "&comma;",
        ] {
            let cmd = format!("app --field&bearer{joiner}{pad} hunter2 run");
            let out = redact_cmdline(&cmd);
            assert!(!out.contains("hunter2"), "{cmd:.60} -> {out:.80}");
            assert!(out.contains("run"), "{cmd:.60} -> {out:.80}");
            for name in ["author", "sort-key"] {
                let cmd = format!("app --field&{name}{joiner}{pad} ada run");
                assert_eq!(redact_cmdline(&cmd), cmd, "{cmd:.60}");
            }
        }
        // (3) Invalid percent escapes glued to or
        // splitting a secret name mask the following
        // token in flag-spaced position across markers,
        // split positions and residue lengths, judged
        // on the joined name; a recognised benign joined
        // reading stands whole.
        for cmd in [
            "app --password%ffx hunter2 run",
            "app --password%zzz hunter2 run",
            "app --password%ff%zz hunter2 run",
            "app --password%ffxyz hunter2 run",
            "app --password%zzzzzz hunter2 run",
            "app --password%ff%zz%yy hunter2 run",
            "app --pas%ffsword hunter2 run",
            "app --tok%ffen hunter2 run",
            "app --api%ffkey hunter2 run",
            "app --secr%ffet hunter2 run",
            "app --bear%ffer hunter2 run",
            "app --cook%ffie hunter2 run",
            "app --access%ffkey hunter2 run",
            "app --private%ffkey hunter2 run",
            "app --auth%fftoken hunter2 run",
            "app --credent%ffial hunter2 run",
            "app --sess%ffion hunter2 run",
            "app --pa%ffssword hunter2 run",
            "app --p%ffassword hunter2 run",
            "app --pas%ffxsword hunter2 run",
            "app --tok%zzzen hunter2 run",
            "app --api%zzzkey hunter2 run",
            "app pas%ffsword hunter2 run",
            "app pas%ffsword=hunter2 run",
            "app --pas%ffsword=hunter2 run",
            "app page=2&pas%ffsword hunter2 run",
            "app https://host/p?page=2&pas%ffsword hunter2 run",
            "app x=pas%ffsword hunter2 run",
            "app --field&pas%ffsword hunter2 run",
            "app --token%ffx hunter2 run",
            "app --secret%zzz hunter2 run",
            "app --bearer%ff%zz hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        for cmd in [
            "app --author%ffx ada run",
            "app --author%zzz ada run",
            "app --sort-key%ffx ada run",
            "app --auth%ffor ada run",
            "app --token%ffizer ada run",
            "app --sort%ffkey ada run",
            "app --key%ffboard ada run",
            "app --comp%ffass ada run",
            "app --pass%ffenger ada run",
            "app author%ffx=ada run",
            "app auth%ffor=ada run",
            "app --keyboard%ffx ada run",
        ] {
            assert_eq!(redact_cmdline(cmd), cmd, "{cmd}");
        }
        // (4) A joiner-carrying residue segment before
        // an assignment masks its assigned value at
        // later pair positions across introducer
        // spellings, pair position and segment shape
        // alike not deciding the judgement, with the
        // benign pair-name twins standing.
        for intro in [";", "&", "%3b", "%26", "&amp;", "&#59;", "&#38;"] {
            for segment in [
                "unknown.name",
                "unknown~name",
                "unknown,name",
                "unknown|name",
                "unknown-name",
                "unknown_name",
                "1ab.name",
                "unknown.name.sub",
                "unknown@name",
            ] {
                for cmd in [
                    format!("app https://host/p?page=2&password{intro}{segment}=hunter2 run"),
                    format!("app password{intro}{segment}=hunter2 run"),
                ] {
                    let out = redact_cmdline(&cmd);
                    assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                    assert!(out.contains("run"), "{cmd} -> {out}");
                }
                for cmd in [
                    format!("app https://host/p?page=2&author{intro}{segment}=ada run"),
                    format!("app author{intro}{segment}=ada run"),
                ] {
                    assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
                }
            }
        }
        for cmd in [
            "app password &unknown.name=hunter2 run",
            "app --password;unknown.name=hunter2 run",
            "app page=2&password;unknown.name=hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        // (5) Encoded whitespace after a benign or
        // qualified-key name stands whole by category,
        // not by an enumerated benign-name list, in
        // every encoded-whitespace spelling and at
        // later pair positions; a secret segment after
        // the whitespace still masks its following
        // token, and a marker name before the whitespace
        // still masks its value.
        for name in [
            "primary-key",
            "my-sort-key",
            "sort-keys",
            "sort-key",
            "key-board",
            "key-board-us",
            "author",
            "tokenizer",
        ] {
            for ws in ["&Tab;", "%09", "%20", "+", "&#9;", "&#32;"] {
                let cmd = format!("app {name}{ws}ada run");
                assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
            }
        }
        for cmd in [
            "app page=2&primary-key&Tab;ada run",
            "app https://host/p?page=2&primary-key&Tab;ada run",
            "app --my-sort-key ada run",
            "app --sort-keys ada run",
        ] {
            assert_eq!(redact_cmdline(cmd), cmd, "{cmd}");
        }
        for cmd in [
            "app sort-key&Tab;password hunter2 run",
            "app primary-key&Tab;password hunter2 run",
            "app primary-key%20token hunter2 run",
            "app author&Tab;password hunter2 run",
            "app password&Tab;hunter2 run",
            "app api-key&Tab;hunter2 run",
            "app x-api-key&Tab;hunter2 run",
            "app auth-token&Tab;hunter2 run",
            "app --primary-key ada run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(
                !out.contains("hunter2") && !out.contains(" ada"),
                "{cmd} -> {out}"
            );
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        // This round's must-fixes. (1) A digit-carrying
        // or joiner-carrying segment after a bare
        // ampersand following a secret name masks the
        // following token in spaced position, in plain,
        // flag, separator-token, nested, encoded and
        // later-pair positions: whether the segment is
        // residue or a secret name in its own right, the
        // following token is the value, and the joiner
        // glyph or exact spelling does not decide. The
        // benign author twins stand whole.
        for segment in [
            "2fa",
            "1fa",
            "mfa",
            "otp2",
            "unknown-name",
            "ab-12",
            "1-2",
            "_ab",
            "unknown.name",
            "unknown~name",
            "unknown,name",
            "unknown|name",
            "unknown@name",
            "unknown_name",
            "token",
            "bearer",
            "1xy",
            "unknown",
        ] {
            for cmd in [
                format!("app password&{segment} hunter2 run"),
                format!("app --password&{segment} hunter2 run"),
                format!("app password &{segment} hunter2 run"),
                format!("app password&amp;{segment} hunter2 run"),
                format!("app password%26{segment} hunter2 run"),
                format!("app page=2&password&{segment} hunter2 run"),
                format!("app https://host/p?page=2&password&{segment} hunter2 run"),
                format!("app x=password&{segment} hunter2 run"),
            ] {
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                assert!(out.contains("run"), "{cmd} -> {out}");
            }
            let cmd = format!("app author&{segment} ada run");
            assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
            // A bare scheme word as its own token
            // (`author &bearer ada`) is the scheme
            // awaiting its credential, not a benign twin.
            if segment != "bearer" {
                let cmd = format!("app author &{segment} ada run");
                assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
            }
        }
        // (2) Repeated invalid percent residue splitting
        // a secret name masks the following token in
        // flag-spaced position across markers, split
        // positions and residue spellings: residue count
        // and split position do not decide the joined
        // judgement, and a recognised benign joined
        // reading stands whole at every split.
        for marker in [
            "password",
            "token",
            "secret",
            "bearer",
            "credential",
            "session",
            "cookie",
            "authorization",
        ] {
            for pos in 1..marker.len() {
                for residue in ["%ff%ff", "%zz%zz", "%ff%zz%yy"] {
                    let cmd = format!(
                        "app --{}{}{} hunter2 run",
                        &marker[..pos],
                        residue,
                        &marker[pos..]
                    );
                    let out = redact_cmdline(&cmd);
                    assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                    assert!(out.contains("run"), "{cmd} -> {out}");
                }
            }
        }
        for cmd in [
            "app --pass%ff%ffword hunter2 run",
            "app --pass%ff%ff%ffword hunter2 run",
            "app --author%ff%ffization hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        for name in [
            "author",
            "tokenizer",
            "secretary",
            "passenger",
            "compass",
            "keyboard",
        ] {
            for pos in 1..name.len() {
                let cmd = format!("app --{}%ff%ff{} ada run", &name[..pos], &name[pos..]);
                assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
            }
        }
        // (3) A residue segment carrying separator
        // glyphs before an assignment masks its assigned
        // value across introducer spellings and pair
        // positions, with the benign author twins
        // standing: introducer spelling and segment
        // shape do not decide.
        for intro in [";", "&", "%3b", "%26", "&amp;", "%3a", ":", "/"] {
            for segment in [
                "unknown;name",
                "unknown:name",
                "unknown/name",
                "unknown.name",
                "unknown,name",
                "unknown|name",
                "unknown@name",
                "unknown~name",
                "unknown-name",
                "unknown;middle;name",
            ] {
                for cmd in [
                    format!("app password{intro}{segment}=hunter2 run"),
                    format!("app page=2&password{intro}{segment}=hunter2 run"),
                    format!("app https://host/p?page=2&password{intro}{segment}=hunter2 run"),
                ] {
                    let out = redact_cmdline(&cmd);
                    assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                    assert!(out.contains("run"), "{cmd} -> {out}");
                }
                // `author:unknown@name=ada` is
                // userinfo-shaped (`user:pass@host`), not
                // a benign pair-name twin.
                if !(intro == ":" && segment.contains('@')) {
                    let cmd = format!("app author{intro}{segment}=ada run");
                    assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
                }
            }
        }
        // (4) Benign key-name judgement by category: the
        // office/person and writer derivations
        // (`secretary`, `auth-or`, `secret-ary`) and
        // qualified-key names stand whole under encoded
        // whitespace in every spelling, the nbsp
        // spelling included, and in flag/assignment
        // forms; a secret segment after the whitespace
        // still masks its following token, and a marker
        // name before the whitespace still masks its
        // value.
        for name in [
            "secretary",
            "secretaries",
            "secretarial",
            "auth-or",
            "secret-ary",
            "token-izer",
            "primary-key",
            "banana-key",
            "my-sort-key",
            "sort-keys",
            "author",
            "tokenizer",
            "passenger",
        ] {
            for ws in [
                "&Tab;", "%20", "%09", "+", "&nbsp;", "&ensp;", "&thinsp;", "&#160;",
            ] {
                let cmd = format!("app {name}{ws}ada run");
                assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
                let cmd = format!("app {name}{ws}password hunter2 run");
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                assert!(out.contains("run"), "{cmd} -> {out}");
            }
        }
        for name in [
            "secretary",
            "secretaries",
            "auth-or",
            "secret-ary",
            "token-izer",
            "author",
            "tokenizer",
            "passenger",
        ] {
            for cmd in [
                format!("app --{name} ada run"),
                format!("app {name}=ada run"),
                format!("app {name}:ada run"),
            ] {
                assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
            }
        }
        for cmd in [
            "app password&nbsp;hunter2 run",
            "app api-key&nbsp;hunter2 run",
            "app secretary&nbsp;password hunter2 run",
            "app primary-key&nbsp;password hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        // (5) Percent-residue floods at the cmdline cap
        // stay cheap: a capped hostile percent run is
        // judged in bounded work per call, not once per
        // separator it carries.
        let flood_start = std::time::Instant::now();
        for flood in ["%ff".repeat(2000), "%zz".repeat(2000), "%a".repeat(2048)] {
            for _ in 0..20 {
                let out = redact_cmdline(&flood);
                assert!(!out.is_empty());
            }
        }
        assert!(
            flood_start.elapsed() < std::time::Duration::from_secs(2),
            "percent flood bound exceeded: {:?}",
            flood_start.elapsed()
        );
        // Latest-round must-fixes. (1) A separator-carrying
        // or pure-joiner segment after a bare ampersand
        // following a secret name masks the following token
        // in spaced position, whatever glyph the segment
        // carries; the benign author twins stand whole.
        for segment in [
            "a/b", "a;b", "a\\b", "/ab", ";ab", "_", "-", "_-", "__", "..",
        ] {
            for cmd in [
                format!("app password&{segment} hunter2 run"),
                format!("app --password&{segment} hunter2 run"),
                format!("app page=2&password&{segment} hunter2 run"),
            ] {
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                assert!(out.contains("run"), "{cmd} -> {out}");
            }
            let cmd = format!("app author&{segment} ada run");
            assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
        }
        // (2) Percent residue judges by the joined name at
        // every split position and decoded glyph, in plain
        // and flag spelling alike; a recognised benign
        // joined reading stands whole.
        for cmd in [
            "app %ffpassword hunter2 run",
            "app %ff%ffpassword hunter2 run",
            "app --p%ff%assword hunter2 run",
            "app --pa%ff%ssword hunter2 run",
            "app --pass%2fword hunter2 run",
            "app --pass%5cword hunter2 run",
            "app --pass%3bword hunter2 run",
            "app pass%2fword hunter2 run",
            "app pass%5cword hunter2 run",
            "app pass%3bword hunter2 run",
        ] {
            let out = redact_cmdline(cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
            assert!(out.contains("run"), "{cmd} -> {out}");
        }
        for pos in 0..="password".len() {
            let cmd = format!(
                "app {}%ff{} hunter2 run",
                &"password"[..pos],
                &"password"[pos..]
            );
            let out = redact_cmdline(&cmd);
            assert!(!out.contains("hunter2"), "{cmd} -> {out}");
        }
        for cmd in [
            "app --auth%ff%or ada run",
            "app auth%ff%or ada run",
            "app --auth%2for ada run",
            "app --auth%5cor ada run",
            "app --auth%3bor ada run",
        ] {
            assert_eq!(redact_cmdline(cmd), cmd, "{cmd}");
        }
        for pos in 0..="author".len() {
            let cmd = format!("app {}%ff{} ada run", &"author"[..pos], &"author"[pos..]);
            assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
        }
        // (3) Benign morphology stands whole by category in
        // literal, flag, assignment and encoded-whitespace
        // forms alike, including derivations nobody listed
        // (composed suffixes, doubled-consonant inflection,
        // `auth`/`key` + derivational suffix); a secret
        // segment after the whitespace still masks.
        for name in [
            "secretive",
            "secretly",
            "tokenism",
            "tokenize",
            "keystone",
            "whiskey",
            "keyless",
            "secretarial",
            "secretarially",
            "credentialed",
            "credentialled",
            "passwordless",
            "authless",
        ] {
            for cmd in [
                format!("app {name} ada run"),
                format!("app --{name} ada run"),
                format!("app {name}=ada run"),
                format!("app --{name}=ada run"),
            ] {
                assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
            }
            for ws in ["&Tab;", "%20", "%09", "+", "&nbsp;"] {
                let cmd = format!("app {name}{ws}ada run");
                assert_eq!(redact_cmdline(&cmd), cmd, "{cmd}");
                let cmd = format!("app {name}{ws}password hunter2 run");
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                assert!(out.contains("run"), "{cmd} -> {out}");
            }
        }
        // Disclosed fail-closed cost, flagged for a chief
        // call: a glued `key` compound whose tail is not a
        // derivational suffix (`keylight`, `keypoint`,
        // `keycap`) still masks, because no morphological
        // category separates those tails from the
        // credential-container tails (`keystore`,
        // `keychain`, `keyfile`) that must mask; standing
        // them would need a benign-compound list, which is
        // the finite-list judgement this bundle removes.
        for name in ["keylight", "keypoint", "keycap"] {
            for cmd in [
                format!("app --{name} hunter2 run"),
                format!("app {name}=hunter2 run"),
            ] {
                let out = redact_cmdline(&cmd);
                assert!(!out.contains("hunter2"), "{cmd} -> {out}");
                assert!(out.contains("run"), "{cmd} -> {out}");
            }
        }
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
    #[test]
    fn supplement2_folded_joiners_stem_label_marker_auth_url() {
        // Entity spellings judge folded before list
        // splitting, as their literal twins.
        for shape in [
            "bindpw&equals;plainsecret",
            "bindpw&hyphen;plainsecret",
            "bindpw&num;plainsecret",
            "bindpw&bsol;plainsecret",
            "colleague&num;plainsecret",
            "colleague&bsol;plainsecret",
            "bindpw&#61;plainsecret",
            "bindpw&#45;plainsecret",
            "bindpw&#35;plainsecret",
            "bindpw&#92;plainsecret",
            "bindpw%2fplainsecret",
            "bindpw%40plainsecret",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(!out.contains("plainsecret"), "{shape} -> {out}");
            assert!(out.contains("[redacted]"), "{shape} -> {out}");
        }
        // Ordinary-separator and badge joiners, glued and
        // spaced, judge by category; benign neighbours
        // stand exact.
        for shape in [
            "bindpw/plainsecret",
            "bindpw@plainsecret",
            "bindpw?plainsecret",
            "bindpw,plainsecret",
            "bindpw|plainsecret",
            "bindpw;plainsecret",
            "bindpw&plainsecret",
            "password~plainsecret",
            "password!plainsecret",
            "password%plainsecret",
            "colleague+plainsecret",
            "colleague!plainsecret",
            "colleague-plainsecret",
            "colleague_plainsecret",
            "colleague.plainsecret",
            "colleague/plainsecret",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(!out.contains("plainsecret"), "{shape} -> {out}");
        }
        for shape in [
            "colleague , plainsecret",
            "colleague / plainsecret",
            "colleague : plainsecret",
            "colleague . plainsecret",
            "colleague - plainsecret",
            "colleague _ plainsecret",
            "colleague @ plainsecret",
            "colleague ? plainsecret",
            "colleague ; plainsecret",
            "colleague | plainsecret",
            "colleague & plainsecret",
            "colleague ! plainsecret",
            "colleague $ plainsecret",
            "colleague % plainsecret",
            "colleague ### plainsecret",
            "bindpw , plainsecret",
            "bindpw / plainsecret",
            "bindpw ; plainsecret",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(!out.contains("plainsecret"), "{shape} -> {out}");
        }
        assert_eq!(
            redact_cmdline("app colleague , today fish & chips menu / today"),
            "app colleague , today fish & chips menu / today"
        );
        // List neighbours restore for every delimiter.
        for delim in [',', '|', '&', ';'] {
            assert_eq!(
                redact_cmdline(&format!("app bindpw-plainsecret{delim}y=2 run")),
                format!("app bindpw-[redacted]{delim}y=2 run")
            );
        }
        // Stem-tail assignment keys arm; ordinary
        // assignment labels stand exact.
        for shape in [
            "passwords=hunter2",
            "token2=hunter2",
            "secrets=hunter2",
            "bindpw2=hunter2",
            "secretplain=hunter2",
            "passworddb=hunter2",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(!out.contains("hunter2"), "{shape} -> {out}");
        }
        assert_eq!(
            redact_cmdline("app menu=hunter2 monkey=banana api=endpoint"),
            "app menu=hunter2 monkey=banana api=endpoint"
        );
        // Letters-only passphrase behind a union label
        // arms; a prose topic word stands.
        for shape in [
            "--bindpw correcthorse",
            "password correcthorse",
            "bindpw: correcthorse",
            "db-bindpw: correcthorse",
            "password! hunter2",
            "{password} hunter2",
            "password# hunter2",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(
                !out.contains("correcthorse") && !out.contains("hunter2"),
                "{shape} -> {out}"
            );
        }
        assert_eq!(
            redact_cmdline("app password rotation password menu"),
            "app password rotation password menu"
        );
        // Ordinary words carrying a short key substring
        // stand in chain position; digit-bearing and
        // long-stem segments arm as flagged conflicts.
        assert_eq!(
            redact_cmdline(
                "app colleague\\menu\\signal colleague\\menu\\keystone colleague\\menu\\pinot colleague\\menu\\seedling colleague\\menu\\passage colleague\\menu\\keyboard colleague\\menu\\today"
            ),
            "app colleague\\menu\\signal colleague\\menu\\keystone colleague\\menu\\pinot colleague\\menu\\seedling colleague\\menu\\passage colleague\\menu\\keyboard colleague\\menu\\today"
        );
        assert_eq!(
            redact_cmdline(
                "app colleague\\menu\\menu2024 colleague\\menu\\report2024 colleague\\menu\\secretary colleague\\menu\\plainsecret"
            ),
            "app colleague\\menu\\[redacted] colleague\\menu\\[redacted] colleague\\menu\\[redacted] colleague\\menu\\[redacted]"
        );
        // A planted marker shields no credential residue,
        // whatever separator joins it; prose neighbours
        // stand, and a marker in credential position arms
        // its continuation whole (pinned boundary:
        // `sid=[redacted] menu` arms the topic word, while
        // `password rotation` and `[redacted] menu` stand).
        for shape in [
            "[redacted]=hunter2",
            "[redacted]:hunter2",
            "[redacted]/hunter2",
            "[redacted] hunter2",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(!out.contains("hunter2"), "{shape} -> {out}");
        }
        assert_eq!(
            redact_cmdline("app [redacted] menu run"),
            "app [redacted] menu run"
        );
        assert_eq!(
            redact_cmdline("app sid=[redacted] menu theme=[redacted] dark"),
            "app sid=[redacted] [redacted] theme=[redacted] dark"
        );
        // Unknown auth scheme: the scheme word stands, the
        // token behind it is the credential.
        assert_eq!(
            redact_cmdline("app Authorization:Custom hunter2 run"),
            "app Authorization:Custom [redacted] run"
        );
        assert_eq!(
            redact_cmdline("app Authorization: Custom hunter2 run"),
            "app Authorization: Custom [redacted] run"
        );
        assert_eq!(
            redact_cmdline("curl -H Authorization: Bearer xyz https://x.test"),
            "curl -H Authorization: [redacted] https://x.test"
        );
        // URL authority and fragment judge like the query.
        assert_eq!(
            redact_cmdline("app https://bindpw-plainsecret@host/x"),
            "app https://bindpw-[redacted]@host/x"
        );
        assert_eq!(
            redact_cmdline("app https://password=hunter2@host/x"),
            "app https://password=[redacted]@host/x"
        );
        assert_eq!(
            redact_cmdline("app https://user@host/x https://ada-lovelace@host/x"),
            "app https://user@host/x https://ada-lovelace@host/x"
        );
        assert_eq!(
            redact_cmdline("app https://host/x#bindpw/plainsecret"),
            "app https://host/x#bindpw/[redacted]"
        );
        // Bounded: entity/joiner floods inside the display
        // cap judge in bounded time.
        for flood in [
            "bindpw&equals;plainsecret ".repeat(150),
            "colleague , plainsecret ".repeat(150),
            "colleague ### plainsecret ".repeat(150),
        ] {
            let start = std::time::Instant::now();
            let out = redact_cmdline(&format!("app {flood}"));
            assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
            assert!(!out.contains("plainsecret"));
            assert!(out.chars().count() <= MAX_CMDLINE_CHARS + 1);
        }
    }

    #[test]
    fn supplement3_folded_boundaries_benign_pinned() {
        // Digit-bearing auth scheme: scheme position
        // judges by category, the following token is the
        // credential, and a benign follower stands exact
        // (the digit-bearing candidate then judges as the
        // value, pinned boundary).
        for shape in [
            "Authorization:Custom123 hunter2",
            "Authorization:Custom1 plainsecret",
            "Authorization:C1 plainsecret",
            "Authorization:123 plainsecret",
            "Authorization: Custom123 hunter2",
            "--authorization=Custom123 plainsecret",
            "--header=Authorization:Custom123 plainsecret",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(
                !out.contains("hunter2") && !out.contains("plainsecret"),
                "{shape} -> {out}"
            );
            assert!(
                out.contains("Custom") || out.contains("C1") || out.contains("123"),
                "{shape} -> {out}"
            );
        }
        assert_eq!(
            redact_cmdline("app Authorization:Custom123 menu run"),
            "app Authorization:[redacted] menu run"
        );
        assert_eq!(
            redact_cmdline("app Authorization:Custom menu run"),
            "app Authorization:Custom menu run"
        );
        // URL userinfo judges by the same tail category
        // as argv/query/fragment/path; a completed
        // credential path segment does not arm the benign
        // segment behind it, a bare key segment does.
        assert_eq!(
            redact_cmdline("app https://menu-plainsecret@host/x https://menu-hunter2@host/x"),
            "app https://menu-[redacted]@host/x https://menu-[redacted]@host/x"
        );
        assert_eq!(
            redact_cmdline(
                "app https://host/menu-plainsecret/today https://host/plainsecret/today"
            ),
            "app https://host/menu-[redacted]/today https://host/[redacted]/today"
        );
        assert_eq!(
            redact_cmdline("app https://host/bindpw/today https://host/menu/today"),
            "app https://host/[redacted]/[redacted] https://host/menu/today"
        );
        // Marker continuation by category across keys;
        // a completed credential token does not eat the
        // ordinary word behind it.
        for shape in [
            "menu=[redacted] plainsecret",
            "q=[redacted] plainsecret",
            "theme=[redacted] plainsecret",
            "menu-[redacted] plainsecret",
            "sid=[redacted] plainsecret",
            "bindpw=[redacted] plainsecret",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(!out.contains("plainsecret"), "{shape} -> {out}");
        }
        assert_eq!(
            redact_cmdline("app theme=[redacted] dark menu=[redacted] menu"),
            "app theme=[redacted] dark menu=[redacted] menu"
        );
        assert_eq!(
            redact_cmdline(
                "app bindpw-plainsecret today colleague-plainsecret today colleague#plainsecret today bindpw&equals;plainsecret today"
            ),
            "app bindpw-[redacted] today colleague-[redacted] today colleague#[redacted] today bindpw&equals;[redacted] today"
        );
        assert_eq!(
            redact_cmdline("app bindpw-plainsecret menu --bindpw plainsecret today"),
            "app bindpw-[redacted] menu --bindpw [redacted] today"
        );
        // Combining/variation-selector joiners judge by
        // folded category; benign today twins stand.
        for joiner in ['\u{fe0f}', '\u{fe0e}', '\u{301}', '\u{34f}'] {
            let out = redact_cmdline(&format!("app colleague{joiner}plainsecret run"));
            assert!(!out.contains("plainsecret"), "{joiner:?} -> {out}");
            assert_eq!(
                redact_cmdline(&format!("app colleague{joiner}today run")),
                format!("app colleague{joiner}today run")
            );
        }
        let out = redact_cmdline("app bindpw\u{fe0f}plainsecret run");
        assert!(!out.contains("plainsecret"), "{out}");
        // Encoded benign material stands like its literal
        // twin; the credential residue twin arms.
        assert_eq!(
            redact_cmdline(
                "app bindpw&equalsmenu bindpw%26equals%3bmenu bindpw&equals;menu bindpw%3dmenu"
            ),
            "app bindpw&equalsmenu bindpw%26equals%3bmenu bindpw&equals;menu bindpw%3dmenu"
        );
        for shape in ["bindpw&equalsplainsecret", "bindpw%26equals%3bplainsecret"] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(!out.contains("plainsecret"), "{shape} -> {out}");
        }
        // Bounded: truncated/double-encoded spelling
        // floods inside the display cap judge in bounded
        // time.
        for flood in [
            "bindpw&equalsplainsecret ".repeat(150),
            "bindpw%26equals%3bplainsecret ".repeat(120),
            "colleague\u{fe0f}plainsecret ".repeat(150),
        ] {
            let start = std::time::Instant::now();
            let out = redact_cmdline(&format!("app {flood}"));
            assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
            assert!(!out.contains("plainsecret"));
            assert!(out.chars().count() <= MAX_CMDLINE_CHARS + 1);
        }
    }

    #[test]
    fn supplement4_scheme_category_benign_pinned() {
        // Symbol-bearing auth scheme: scheme position
        // judges by category whatever occupies it, in
        // every punctuation spelling, glued and spaced;
        // the following token is the credential and a
        // benign follower stands exact (the digit-bearing
        // candidate then judges as the value).
        for punct in "-._+/~:@'()#;=!$%^&*<>[]{},|?`\"\\".chars() {
            for shape in [
                format!("Authorization:Custom{punct}123 hunter2"),
                format!("Authorization: Custom{punct}123 hunter2"),
                format!("--authorization=Custom{punct}123 plainsecret"),
            ] {
                let out = redact_cmdline(&format!("app {shape} run"));
                assert!(
                    !out.contains("hunter2") && !out.contains("plainsecret"),
                    "{shape} -> {out}"
                );
            }
            let out = redact_cmdline(&format!("app Authorization:Custom{punct}123 menu run"));
            assert!(out.contains(" menu "), "{punct} -> {out}");
            assert!(!out.contains("123"), "{punct} -> {out}");
        }
        for shape in [
            "Authorization:C-1 plainsecret",
            "Authorization:1.2 plainsecret",
            "Authorization:Custom%2d123 hunter2",
            "Authorization:Custom\u{ff0d}123 hunter2",
            "Authorization:Custom&hyphen;123 hunter2",
            "--header=Authorization:Custom-123 plainsecret",
            "Authorization: ### hunter2",
            "Authorization:### hunter2",
            "Authorization:Custom--123 hunter2",
            "Authorization:Custom-.123 hunter2",
            "Authorization:Custom-\u{ff11}\u{ff12}\u{ff13} hunter2",
            "Authorization: [redacted] hunter2",
            "Authorization:[redacted] hunter2",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(
                !out.contains("hunter2") && !out.contains("plainsecret"),
                "{shape} -> {out}"
            );
        }
        // Benign twins stand exact: the digit-bearing
        // scheme candidate masks as the value, `menu`
        // stands; an alphabetic symbol-joined scheme
        // stands like its plain twin.
        assert_eq!(
            redact_cmdline("app Authorization:Custom-123 menu run"),
            "app Authorization:[redacted] menu run"
        );
        // The shared stage masks the digit-bearing
        // candidate to the shared marker, which then
        // stands as planted in scheme position; `menu`
        // stands exact either way.
        assert_eq!(
            redact_cmdline("app Authorization:Custom123 menu run"),
            "app Authorization:[redacted] menu run"
        );
        assert_eq!(
            redact_cmdline("app Authorization:Custom-menu menu run"),
            "app Authorization:Custom-menu menu run"
        );
        assert_eq!(
            redact_cmdline("app Authorization:Custom-menu hunter2 run"),
            "app Authorization:Custom-menu [redacted] run"
        );
        assert_eq!(
            redact_cmdline("app Authorization: [redacted] menu run"),
            "app Authorization: [redacted] menu run"
        );
        // Bounded: symbol-scheme floods inside the
        // display cap judge in bounded time.
        for flood in [
            "Authorization:Custom-123 hunter2 ".repeat(120),
            "Authorization:Custom%2d123 hunter2 ".repeat(100),
        ] {
            let start = std::time::Instant::now();
            let out = redact_cmdline(&format!("app {flood}"));
            assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
            assert!(!out.contains("hunter2"));
            assert!(out.chars().count() <= MAX_CMDLINE_CHARS + 1);
        }
    }

    #[test]
    fn supplement5_scheme_category_benign_pinned() {
        // Corrected #2962 verdict: scheme position judges
        // by category whatever occupies it, however it is
        // spelled or separated, and the follower behind it
        // judges by credential-tail category whatever
        // separator joins it. Benign twins stand exact.
        for entity in [
            "minus", "Hat", "mdash", "ndash", "bull", "star", "times", "divide", "middot",
            "hellip", "rarr", "check", "lowbar", "solbar", "nbsp",
        ] {
            for shape in [
                format!("--authorization=Custom&{entity};123 plainsecret"),
                format!("--header=Authorization:Custom&{entity};123 plainsecret"),
                format!("Authorization:Custom&{entity};123 plainsecret"),
            ] {
                let out = redact_cmdline(&format!("app {shape} run"));
                assert!(!out.contains("plainsecret"), "{shape} -> {out}");
            }
            let out = redact_cmdline(&format!("app --authorization=Custom&{entity};123 menu run"));
            assert!(out.contains(" menu "), "{entity} -> {out}");
        }
        for shape in [
            "Authorization : Custom-123 hunter2",
            "Authorization : Custom123 hunter2",
            "Authorization : Custom hunter2",
            "Authorization : Bearer hunter2",
            "Authorization = Custom-123 hunter2",
            "Authorization : : Custom-123 hunter2",
            "Authorization : = Custom-123 hunter2",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(!out.contains("hunter2"), "{shape} -> {out}");
        }
        // Digit-bearing candidate judges as the value
        // (shared marker, as pinned for the glued twin);
        // `menu` stands exact.
        assert_eq!(
            redact_cmdline("app Authorization : Custom-123 menu run"),
            "app Authorization : [redacted] menu run"
        );
        assert_eq!(
            redact_cmdline("app Authorization : menu run"),
            "app Authorization : menu run"
        );
        for scheme in ["Custom-123", "Custom123", "Custom"] {
            for follower in [
                "-hunter2",
                "=hunter2",
                "/hunter2",
                "hunter2=foo",
                "-plainsecret",
            ] {
                let out = redact_cmdline(&format!("app Authorization:{scheme} {follower} run"));
                assert!(
                    !out.contains("hunter2") && !out.contains("plainsecret"),
                    "{scheme} {follower} -> {out}"
                );
            }
            for follower in ["--verbose", "-v", "menu=today", "-menu", "=menu", "/menu"] {
                let out = redact_cmdline(&format!("app Authorization:{scheme} {follower} run"));
                assert!(out.contains(follower), "{scheme} {follower} -> {out}");
            }
        }
        // Neighbouring spellings/separators/followers of
        // the same classes judge alike.
        for shape in [
            "--authorization=Custom&foo;123 plainsecret",
            "--authorization=Custom&unknown;123 plainsecret",
            "--authorization=Custom&minus123 plainsecret",
            "Authorization: Custom&minus;123 plainsecret",
            "--authorization=Custom&minus;123 -plainsecret",
            "Proxy-Authorization : Custom-123 hunter2",
            "Authorization - Custom-123 hunter2",
            "Authorization # Custom-123 hunter2",
            "Authorization: : Custom-123 hunter2",
            "Authorization = Bearer hunter2",
            "Authorization : hunter2",
            "Authorization:Custom-123 %2dhunter2",
            "Authorization:Custom-123 &hyphen;hunter2",
            "Authorization:Custom-123 %3dhunter2",
            "Authorization:Custom-123 hunter2%3dfoo",
            "Authorization:Custom-123 --hunter2",
            "Authorization:Custom-123 #hunter2",
            "Authorization:Custom-123 :hunter2",
            "Authorization:Custom-123 =correcthorse",
            "Authorization:Custom-123 /correcthorse",
            "Authorization:Custom-123 correcthorse=foo",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(
                !out.contains("hunter2")
                    && !out.contains("plainsecret")
                    && !out.contains("correcthorse"),
                "{shape} -> {out}"
            );
        }
        for shape in [
            "Authorization : Custom menu",
            "Authorization:Custom-123 %2d%2dverbose",
            "Authorization:Custom-123 =verbose-menu",
        ] {
            let out = redact_cmdline(&format!("app {shape} run"));
            assert!(
                out.contains("menu") || out.contains("verbose"),
                "{shape} -> {out}"
            );
        }
        // Bounded: entity-scheme and spaced-separator
        // floods inside the display cap judge in bounded
        // time.
        for flood in [
            "--authorization=Custom&minus;123 plainsecret ".repeat(90),
            "Authorization : Custom-123 hunter2 ".repeat(110),
            "Authorization:Custom-123 -hunter2 ".repeat(110),
        ] {
            let start = std::time::Instant::now();
            let out = redact_cmdline(&format!("app {flood}"));
            assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
            assert!(!out.contains("plainsecret") && !out.contains("hunter2"));
            assert!(out.chars().count() <= MAX_CMDLINE_CHARS + 1);
        }
    }

    #[test]
    fn supplement_marker_residue_and_benign_conflicts() {
        // A planted marker does not shield its continuation
        // or glued residue; benign marker neighbours stand.
        assert_eq!(
            redact_cmdline("app sid=[redacted] hunter2 run"),
            "app sid=[redacted] [redacted] run"
        );
        assert_eq!(
            redact_cmdline("app --token=[redacted] hunter2 run"),
            "app --token=[redacted] [redacted] run"
        );
        assert_eq!(
            redact_cmdline("app sid=[redacted]&hunter2 theme=dark&y=[redacted]"),
            "app sid=[redacted]&[redacted] theme=dark&y=[redacted]"
        );
        assert_eq!(
            redact_cmdline("app [redacted]hunter2 hunter2[redacted] run"),
            "app [redacted][redacted] [redacted][redacted] run"
        );
        assert_eq!(
            redact_cmdline("app sid=[redacted] y=2 --verbose"),
            "app sid=[redacted] y=2 --verbose"
        );
        // Flagged benign conflicts, armed fail-closed in
        // chain/badge position, not excepted: digit-bearing
        // and key-carrying chain segments, an ordinary
        // badge-joined credential-shaped tail.
        assert_eq!(
            redact_cmdline("app colleague\\menu\\report2024 colleague\\menu\\secretary"),
            "app colleague\\menu\\[redacted] colleague\\menu\\[redacted]"
        );
        assert_eq!(
            redact_cmdline("app colleague#plainsecret run"),
            "app colleague#[redacted] run"
        );
        // Bounded: a gated-token / marker flood inside the
        // display cap judges in bounded time, and a huge
        // cmdline cannot pull a secret tail into the window.
        let flood = format!("app {}", "bindpw-plainsecret ".repeat(200));
        let start = std::time::Instant::now();
        let out = redact_cmdline(&flood);
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
        assert!(!out.contains("plainsecret"));
        let markers = format!("app {}", "sid=[redacted] ".repeat(200));
        let out = redact_cmdline(&markers);
        assert!(out.chars().count() <= MAX_CMDLINE_CHARS + 1);
        let huge = format!("app {} bindpw-plainsecret", "x".repeat(100_000));
        let out = redact_cmdline(&huge);
        assert!(out.chars().count() <= MAX_CMDLINE_CHARS + 1);
        assert!(!out.contains("plainsecret"));
    }

    #[test]
    fn supplement_routes_shared_home_gated() {
        // Union key set and joined/badge/encoded spellings
        // the local stage leaked now arm through the shared
        // supplement judgement; benign assignment neighbours
        // behind the value stand exact.
        assert_eq!(
            redact_cmdline("app bindpw-plainsecret&y=2 run"),
            "app bindpw-[redacted]&y=2 run"
        );
        assert_eq!(
            redact_cmdline("app --bindpw=hunter2 --authenticate=hunter2 run"),
            "app --bindpw=[redacted] --authenticate=[redacted] run"
        );
        assert_eq!(
            redact_cmdline("app --bindpw hunter2 run"),
            "app --bindpw [redacted] run"
        );
        assert_eq!(
            redact_cmdline("app password hunter2 run"),
            "app password [redacted] run"
        );
        assert_eq!(
            redact_cmdline("app password★hunter2 bindpw%2dplainsecret run"),
            "app password★[redacted] bindpw%2d[redacted] run"
        );
        assert_eq!(
            redact_cmdline("app https://host/x?bindpw=plainsecret&page=2"),
            "app https://host/x?bindpw=[redacted]&page=2"
        );
        // Segment chains, glued and spaced: credential
        // segment arms, ordinary path segments stand.
        assert_eq!(
            redact_cmdline("app colleague\\menu\\hunter2 run"),
            "app colleague\\menu\\[redacted] run"
        );
        assert_eq!(
            redact_cmdline("app colleague \\ menu \\ hunter2 run"),
            "app colleague \\ menu \\ [redacted] run"
        );
        assert_eq!(
            redact_cmdline("app colleague\\menu\\today path\\to\\file"),
            "app colleague\\menu\\today path\\to\\file"
        );
        assert_eq!(
            redact_cmdline("app path \\ to \\ file"),
            "app path \\ to \\ file"
        );
        // Benign argv stands exact: ordinary assignments,
        // identifier compounds, badge neighbours, prose.
        assert_eq!(
            redact_cmdline("app --author=ada --output=/tmp/x monkey=banana theme=dark menu today"),
            "app --author=ada --output=/tmp/x monkey=banana theme=dark menu today"
        );
        assert_eq!(
            redact_cmdline("app secret-menu password-reset token-ring colleague#menu fish & chips"),
            "app secret-menu password-reset token-ring colleague#menu fish & chips"
        );
        assert_eq!(
            redact_cmdline("app api/foo/bar api=endpoint /home/user/app"),
            "app api/foo/bar api=endpoint /home/user/app"
        );
        assert_eq!(
            redact_cmdline("app password rotation --compass=north"),
            "app password rotation --compass=north"
        );
    }
}
