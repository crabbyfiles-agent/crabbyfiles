//! Shared line-field escaping for own-format stores.
//!
//! One owner for the tab-separated field escape pair the
//! Calendar and Notes persist stores share byte-for-byte, so
//! the on-disk vocabulary cannot drift between copies.

/// Escape a field for a tab-separated line format: backslash,
/// tab, newline, and carriage return become `\\`, `\t`,
/// `\n`, and `\r`; every other character passes through.
pub fn escape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out
}

/// Same field escape as [`escape_field`], spelled as the
/// verbatim replace chain several stores already use, so
/// migrating those copies preserves their performance
/// characteristics exactly. Backslash is escaped first so
/// the backslashes the later replacements introduce are not
/// themselves re-escaped.
pub fn escape_field_replace_chain(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/// Length of `s` after [`escape_field`]: every backslash, tab,
/// newline, and carriage return byte grows by one.
pub fn escaped_field_len(s: &str) -> usize {
    s.len()
        + s.bytes()
            .filter(|b| matches!(b, b'\\' | b'\t' | b'\n' | b'\r'))
            .count()
}

/// Inverse of [`escape_field`]. Unknown escapes are refused
/// with a `bad escape` error rather than silently kept, so a
/// corrupted or hand-edited store fails closed.
pub fn unescape_field(s: &str) -> Result<String, String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                other => return Err(format!("bad escape \\{:?}", other)),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Escape a field for a pipe-separated line format: `%`,
/// `|`, newline, and carriage return become `%25`, `%7C`,
/// `%0A`, and `%0D`; every other character passes through.
/// Percent is escaped first so an existing `%7C` in the raw
/// field cannot be mistaken for an escaped pipe.
pub fn escape_pipe_field(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

/// Escape a field for a pipe-and-comma-separated line format:
/// `%`, `|`, `,`, newline, and carriage return become `%25`,
/// `%7C`, `%2C`, `%0A`, and `%0D`; every other character
/// passes through. Percent is escaped first so an existing
/// `%7C` in the raw field cannot be mistaken for an escaped
/// pipe.
pub fn escape_pipe_comma_field(text: &str) -> String {
    text.replace('%', "%25")
        .replace('|', "%7C")
        .replace(',', "%2C")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

/// Escape a field for a colon-and-equals-separated line format:
/// `%`, `:`, `=`, and newline become `%25`, `%3A`, `%3D`, and
/// `%0A`; every other character passes through. Percent is
/// escaped first so an existing `%3A` in the raw field cannot
/// be mistaken for an escaped colon.
pub fn escape_colon_equals_field(s: &str) -> String {
    s.replace('%', "%25")
        .replace(':', "%3A")
        .replace('=', "%3D")
        .replace('\n', "%0A")
}

/// Escape a field for a tab-separated line format: `%`, tab,
/// newline, and carriage return become `%25`, `%09`, `%0A`,
/// and `%0D`; every other character passes through. Percent
/// is escaped first so an existing `%09` in the raw field
/// cannot be mistaken for an escaped tab.
pub fn escape_percent_field(s: &str) -> String {
    s.replace('%', "%25")
        .replace('\t', "%09")
        .replace('\n', "%0A")
        .replace('\r', "%0D")
}

/// Escape text for XML content/attributes: `&`, `<`, `>`, and
/// `"` become `&amp;`, `&lt;`, `&gt;`, and `&quot;`; every
/// other character passes through. Ampersand is escaped first
/// so the entities the later replacements introduce are not
/// themselves re-escaped.
pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Like [`xml_escape`] but also escapes `'` as `&apos;`,
/// matching the identical mail autodiscovery, mail CardDAV,
/// and backup service copies this replaces. Kept distinct
/// from [`xml_escape`] so callers whose output must keep a
/// literal apostrophe are unchanged.
pub fn xml_escape_with_apos(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Append `s` HTML-escaped to `out` in one pass: `&`, `<`,
/// `>`, `"`, and `'` become `&amp;`, `&lt;`, `&gt;`,
/// `&quot;`, and `&#39;`; every other character passes
/// through unchanged (including newlines and controls).
/// This is the exact mapping the mail, calendar, and
/// browser copies used; it differs from
/// [`xml_escape_with_apos`] only in the apostrophe entity.
pub fn html_escape_into(out: &mut String, s: &str) {
    let mut rest = s;
    while let Some(at) = rest.find(['&', '<', '>', '"', '\'']) {
        out.push_str(&rest[..at]);
        out.push_str(match &rest[at..at + 1] {
            "&" => "&amp;",
            "<" => "&lt;",
            ">" => "&gt;",
            "\"" => "&quot;",
            _ => "&#39;",
        });
        rest = &rest[at + 1..];
    }
    out.push_str(rest);
}

/// Return `s` HTML-escaped; see [`html_escape_into`].
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    html_escape_into(&mut out, s);
    out
}

/// Last line of command output for an error message, trimmed;
/// `"no output"` when the text is empty or whitespace only,
/// exactly as the local copies behaved.
pub fn last_line_or_no_output(text: &str) -> String {
    text.trim()
        .lines()
        .last()
        .unwrap_or("no output")
        .trim()
        .to_string()
}

/// Lowercase hex encoding, two digits per byte.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Value of one hex digit byte, either case; `None` otherwise.
pub fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Whether `s` is exactly 64 hex digits, either case: the
/// spelling of a SHA-256 digest in hex.
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Hex decoding for test fixtures: two digits per byte, panicking
/// on malformed input exactly as the local test helpers did.
pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Strict boolean spelling: only `true` / `false`.
pub fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Loose boolean spelling: trimmed and case-insensitive, taking
/// `true`/`yes`/`on`/`1` and `false`/`no`/`off`/`0`.
pub fn parse_bool_loose(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" => Some(false),
        _ => None,
    }
}

/// Loose unsigned field: surrounding whitespace is trimmed and
/// any spelling `u64` parsing accepts (`+7`, `007`) is taken.
/// The error quotes the original, untrimmed text.
pub fn parse_u64_field(text: &str, what: &str) -> Result<u64, String> {
    text.trim()
        .parse()
        .map_err(|_| format!("{what} wants a number, got {text:?}"))
}

/// Canonical unsigned field after trimming: no sign, no leading
/// zeros -- `+7`/`007` are not shapes the writers emit and must
/// not alias the same value. The error quotes the trimmed text.
pub fn parse_trimmed_canonical_u64_field(text: &str, what: &str) -> Result<u64, String> {
    let text = text.trim();
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return Err(format!("{what} wants a number, got {text:?}"));
    }
    text.parse()
        .map_err(|_| format!("{what} wants a number, got {text:?}"))
}

/// Canonical signed field after trimming: optional `-`, no
/// leading zeros and no `-0` -- second spellings of one value
/// are refused. The error quotes the trimmed text.
pub fn parse_trimmed_canonical_i64_field(text: &str, what: &str) -> Result<i64, String> {
    let text = text.trim();
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || text == "-0"
    {
        return Err(format!("{what} wants a whole number, got {text:?}"));
    }
    text.parse()
        .map_err(|_| format!("{what} wants a whole number, got {text:?}"))
}

/// Exact canonical unsigned field, no trimming: the only
/// spelling the writers emit. Refuses `+1`, `001` and padded
/// forms, which are second spellings of one recorded value.
pub fn parse_canonical_u64_field(text: &str, what: &str) -> Result<u64, String> {
    text.parse::<u64>()
        .ok()
        .filter(|value| value.to_string() == text)
        .ok_or_else(|| format!("{what} wants a canonical number, got {text:?}"))
}

/// Canonical signed value, exact spelling, no trimming:
/// optional `-`, no leading zeros and no `-0`.
pub fn canonical_i64_option(s: &str) -> Option<i64> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || s == "-0"
    {
        return None;
    }
    s.parse().ok()
}

/// Canonical signed value, exact spelling, no trimming:
/// optional `-`, no leading zeros and no `-0`.
pub fn canonical_i32_option(s: &str) -> Option<i32> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || s == "-0"
    {
        return None;
    }
    s.parse().ok()
}

/// Canonical unsigned value, exact spelling, no trimming:
/// no sign and no leading zeros.
pub fn canonical_u64_option(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Canonical unsigned value, exact spelling, no trimming:
/// no sign and no leading zeros.
pub fn canonical_u32_option(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Canonical unsigned value, exact spelling, no trimming:
/// no sign and no leading zeros.
pub fn canonical_usize_option(text: &str) -> Option<usize> {
    if text.is_empty()
        || !text.bytes().all(|b| b.is_ascii_digit())
        || (text.len() > 1 && text.starts_with('0'))
    {
        return None;
    }
    text.parse().ok()
}

/// Canonical unsigned value, exact spelling, no trimming,
/// with the recorded 20-digit length guard kept: no sign
/// and no leading zeros.
pub fn canonical_u64_len20_option(s: &str) -> Option<u64> {
    if s.is_empty()
        || s.len() > 20
        || !s.bytes().all(|b| b.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    s.parse().ok()
}

/// Refuse a field value outside its allowed vocabulary.
pub fn one_of_field(value: &str, allowed: &[&str], what: &str) -> Result<(), String> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(format!(
            "{what} {value:?} wants one of {}; refusing",
            allowed.join("|")
        ))
    }
}

/// Refuse a field value over its recorded maximum.
pub fn bounded_field(value: u64, max: u64, what: &str) -> Result<(), String> {
    if value > max {
        Err(format!("{what} {value} over {max}; refusing"))
    } else {
        Ok(())
    }
}

/// Parse a yes/no field: only the exact spellings the writers
/// emit are accepted.
pub fn yes_no_field(value: &str, what: &str) -> Result<bool, String> {
    match value {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(format!("{what} {value:?} wants yes|no; refusing")),
    }
}

/// Whether a character is in the canonical invisible/format
/// set the office label guards refuse.
pub fn is_format_char(c: char) -> bool {
    // Canonical invisible/format set (incl. noncharacters):
    // a recorded label must not visually impersonate another
    // or hide credential material from review.
    (c as u32 & 0xffff) >= 0xfffe
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}'
            | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{13430}'..='\u{1343f}'
            | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}')
}

/// Generative credential-shape judgement, the one shared home
/// every recorded-text guard in the backup/office/store
/// record models layers over its finite marker list: a marker
/// list only catches the spellings someone remembered, so
/// this judges the categories instead, and the three crates
/// cannot drift apart by keeping private copies.
///
/// Decoding is bounded: at most three percent/entity decode
/// passes, each linear and never expanding, folding before
/// every pass so fullwidth encoding alphabets
/// (`token\u{ff05}3d`, `password\u{ff06}equals;`) decode like
/// their ASCII twins. Encoded, double-encoded, and
/// unterminated-entity assignments (`token%3Dx`,
/// `password%253d`, `password&#61;`, `password&equals`,
/// percent-encoded control separators like `token%09=`)
/// land in the same shape as plain ones and hostile floods
/// stay linear. The folded view drops invisible format
/// characters (including U+2060 and variation selectors)
/// and combining marks, folds fullwidth/math/circled
/// letters and Cyrillic/Greek confusables to ASCII, and
/// turns control/whitespace into word boundaries, so
/// scheme/PEM/URL judgement sees real words while stem
/// judgement can join key segments (`api-key`, `api_key`,
/// `api key`, `apikey` are one key).
///
/// Refuses, by category rather than spelling list: a
/// credential or identity/session key stem (`password`,
/// `secret`, `token`, `auth`, `session`, `login`,
/// `username`, `pass`, ...) carrying an assignment in any
/// punctuation separator spelling, with any glued compound
/// tail (`secretbanana=`, `cookies2=`, `password123s=`)
/// except an ordinary derived word, or a space-separated
/// phrase tail segmenting into compound
/// suffix/plural/digit material in any combination;
/// leet/confusable-spelled stems; a `--stem value` flag
/// form; an auth scheme carrying a non-word-shaped value
/// at any length; a PEM private-key header shape in any
/// segment/terminator spelling; and URL userinfo (scheme,
/// protocol-relative, backslash-authority, or bare
/// `user:pass@host` with any host).
///
/// Benign neighbours stand: an ordinary derived word
/// (`secretary:`, `tokenizer:`, `passwordless:`,
/// `author:`, `authentication:`), a stem phrase with an
/// ordinary noun (`password policy:`, `token count:`,
/// `cookie recipe:`), scheme words followed or glued to
/// ordinary words (`basic training123456`, `bearer bonds`,
/// `bearer tokenization`, `bearerbonds`) or a redaction
/// placeholder, PEM words in prose (`begin private key
/// management`, `beginner private key notes`), '@' outside
/// a credential authority (`notes // see @home`, `a//b@c`,
/// a plain mailto or email), a path segment
/// (`/home/user/Documents`), and sentence punctuation
/// (`password. Policy`). Fail-closed conflicts are pinned
/// in tests rather than silent: a glued slug phrase
/// (`token_count:`), prose punctuation carrying a word
/// (`password; policy`), an unterminated-entity lookalike
/// (`token&colonial`), ordinary compounds of a short stem
/// (`passport:`, `passbook:`, `cookiecutter:`, `userland:`,
/// `passerby:` — the short strong stems `pass`, `cookie`,
/// `user` judge any non-derivational glued tail as a
/// compound key; wider-vocabulary stems such as `pin` and
/// `backup` refuse exact/plural/digit/credential-suffix
/// compounds but ordinary compound tails stand, so
/// `pine:`, `pink:` and `CRABBY_BACKUP_HOOK_ID=show` are
/// not credential material), ordinary labels of the wider
/// stem vocabulary (`backup:`, `hash:`, `salt:`,
/// `private:`, `recovery:`, `verification:` carrying a
/// value refuse like `otp:`), and a word-shaped scheme
/// value with a digit tail (`bearer token123456` stands
/// as a word). Assignment separators judge by character
/// class: unicode punctuation of any block carrying a
/// value refuses like its ASCII twin, and an unterminated
/// hex entity spelling a separator byte (`&#x3dabc`)
/// judges like the decimal twin (`&#61abc`).
/// Callers keep their finite lists, so nothing previously
/// refused is loosened; a site whose list is stricter (a
/// bare `bearer` marker, say) stays stricter.
pub fn credential_shaped(text: &str) -> bool {
    // Every caller caps its field well below this; past it,
    // refuse rather than allocate an unbounded folded copy.
    if text.len() > 4 * 1024 * 1024 {
        return true;
    }
    let decoded = credential_decode_layers(text);
    let spaced = credential_fold(&decoded);
    let words = credential_word_ranges(&spaced);
    credential_stem_assignment(&spaced, &words)
        || credential_scheme(&spaced, &words)
        || credential_pem(&spaced, &words)
        || credential_url(&spaced)
}

/// Bounded decode layers: percent-escapes and HTML entities,
/// at most three passes, each pass linear and never longer
/// than its input (a percent escape is three bytes for one,
/// an entity at least four for one char, and lossy UTF-8
/// repair of percent-decoded bytes never exceeds the escape
/// bytes it came from). Three passes cover plain, encoded,
/// and double-encoded spellings; a fourth layer is a
/// deliberate boundary, pinned in tests.
fn credential_decode_layers(text: &str) -> String {
    // Fold before every decode pass, not only after the
    // last one: a fullwidth percent or ampersand
    // (`token\u{ff05}3d`, `password\u{ff06}equals;`) is the
    // same encoding alphabet as its ASCII twin once folded,
    // so the category the fold creates must be re-decoded
    // in the same bounded layer count.
    let mut cur = text.to_string();
    for _ in 0..3 {
        let folded = credential_fold(&cur);
        let next = credential_decode_once(&folded);
        if next == folded {
            cur = folded;
            break;
        }
        cur = next;
    }
    cur
}

fn credential_decode_once(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len()
                && bytes[i + 1].is_ascii_hexdigit()
                && bytes[i + 2].is_ascii_hexdigit() =>
            {
                let hex = |b: u8| -> u8 {
                    match b {
                        b'0'..=b'9' => b - b'0',
                        b'a'..=b'f' => b - b'a' + 10,
                        _ => b - b'A' + 10,
                    }
                };
                out.push(hex(bytes[i + 1]) * 16 + hex(bytes[i + 2]));
                i += 3;
            }
            b'&' => match credential_entity(&text[i..]) {
                Some((ch, len)) => {
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    i += len;
                }
                None => {
                    out.push(b'&');
                    i += 1;
                }
            },
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Named entities in the separator/punct vocabulary a
/// credential spelling can hide behind.
const CREDENTIAL_ENTITIES: &[(&str, char)] = &[
    ("equals", '='),
    ("colon", ':'),
    ("sol", '/'),
    ("bsol", '\\'),
    ("tab", '\t'),
    ("newline", '\n'),
    ("nbsp", ' '),
    ("semi", ';'),
    ("quest", '?'),
    ("commat", '@'),
    ("num", '#'),
    ("percnt", '%'),
    ("amp", '&'),
    ("lt", '<'),
    ("gt", '>'),
    ("quot", '"'),
    ("apos", '\''),
    ("plus", '+'),
    ("hyphen", '-'),
    ("dash", '-'),
    ("period", '.'),
    ("lowbar", '_'),
    ("underscore", '_'),
    ("verbar", '|'),
    ("vert", '|'),
    ("lpar", '('),
    ("rpar", ')'),
    ("lsqb", '['),
    ("lbrack", '['),
    ("rsqb", ']'),
    ("rbrack", ']'),
    ("lcub", '{'),
    ("lbrace", '{'),
    ("rcub", '}'),
    ("rbrace", '}'),
    ("ast", '*'),
    ("dollar", '$'),
    ("excl", '!'),
    ("grave", '`'),
    ("tilde", '~'),
    ("hat", '^'),
];

/// One HTML entity at the start of `s` (which starts with
/// '&'): numeric decimal/hex, with or without the trailing
/// semicolon, or a named entity from the vocabulary above.
/// Names match case-insensitively, fail-closed, and the
/// semicolon is optional for named entities too: an
/// unterminated `&equals` or `&colon` directly carrying a
/// value is the same assignment spelling as the terminated
/// twin, so the longest known name that prefixes what
/// follows the '&' decodes whether or not a ';' closes it.
/// (Fail-closed conflict, pinned in tests: a word that
/// merely starts with a known name, `&colonial`, decodes
/// the same way.)
fn credential_entity(s: &str) -> Option<(char, usize)> {
    let mut window_end = s.len().min(16);
    while !s.is_char_boundary(window_end) {
        window_end -= 1;
    }
    let window = &s[..window_end];
    if let Some(semi) = window.find(';') {
        if semi >= 2 {
            let body = &s[1..semi];
            let ch = if let Some(hex) = body.strip_prefix("#x").or_else(|| body.strip_prefix("#X"))
            {
                char::from_u32(u32::from_str_radix(hex, 16).ok()?)?
            } else if let Some(dec) = body.strip_prefix('#') {
                char::from_u32(dec.parse().ok()?)?
            } else {
                CREDENTIAL_ENTITIES
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case(body))
                    .map(|(_, ch)| *ch)?
            };
            return Some((ch, semi + 1));
        }
    }
    // Unterminated named entity: longest known name that
    // prefixes the text after '&', case-insensitively.
    let rest = &s[1..];
    let mut best: Option<(char, usize)> = None;
    for (name, ch) in CREDENTIAL_ENTITIES {
        if rest.len() >= name.len()
            && rest.is_char_boundary(name.len())
            && rest[..name.len()].eq_ignore_ascii_case(name)
            && best.is_none_or(|(_, len)| name.len() > len)
        {
            best = Some((*ch, name.len()));
        }
    }
    if let Some((ch, len)) = best {
        return Some((ch, 1 + len));
    }
    // Numeric entity without the semicolon: digits are
    // consumed greedily, as HTML parsers do.
    let rest = s.strip_prefix("&#")?;
    if let Some(hex) = rest.strip_prefix(['x', 'X']) {
        let digits: usize = hex
            .bytes()
            .take_while(|b| b.is_ascii_hexdigit())
            .count()
            .min(6);
        if digits == 0 {
            return None;
        }
        // An unterminated hex entity whose first two digits
        // spell an ASCII punctuation/control byte is that
        // separator carrying the rest as its value, like the
        // decimal twin (`password&#x3dabc` is `password=abc`,
        // as `password&#61abc` already judged): greedy hex
        // consumption would otherwise swallow a value made
        // of hex letters into a far-plane codepoint and
        // judge the assignment as prose. A byte spelling a
        // letter or digit keeps the greedy reading.
        if digits > 2 {
            if let Ok(byte) = u8::from_str_radix(&hex[..2], 16) {
                if byte.is_ascii_punctuation() || byte.is_ascii_control() {
                    return Some((byte as char, 3 + 2));
                }
            }
        }
        let ch = char::from_u32(u32::from_str_radix(&hex[..digits], 16).ok()?)?;
        Some((ch, 3 + digits))
    } else {
        let digits: usize = rest
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count()
            .min(7);
        if digits == 0 {
            return None;
        }
        let ch = char::from_u32(rest[..digits].parse().ok()?)?;
        Some((ch, 2 + digits))
    }
}

/// Fold to the spaced view judgement runs on: format
/// characters and combining marks dropped (they join the
/// letters around them, as a reader sees one word),
/// confusable/fullwidth/math/circled letters folded to
/// ASCII preserving case, control and whitespace (including
/// percent-decoded controls) turned into word boundaries,
/// and every remaining non-ASCII character that is not
/// alphanumeric (unicode punctuation and symbols of every
/// block: em dash, middle dot, bullet, ellipsis, guillemet,
/// section sign, ratio/small colon, interrobang, small
/// comma, and their kin) folded to one separator sentinel,
/// so the assignment-separator category is judged by
/// character class, not by which punctuation block spelled
/// it. Non-ASCII letters and digits stay themselves.
fn credential_fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if is_format_char(ch) || credential_combining_mark(ch) {
            continue;
        }
        let ch = credential_confusable(ch);
        if ch.is_control() || ch.is_whitespace() {
            out.push(' ');
        } else if !ch.is_ascii() && !ch.is_alphanumeric() {
            out.push('\u{2022}');
        } else {
            out.push(ch);
        }
    }
    out
}

fn credential_combining_mark(c: char) -> bool {
    matches!(c as u32,
        0x0300..=0x036f | 0x0483..=0x0489 | 0x1ab0..=0x1aff
        | 0x1dc0..=0x1dff | 0x20d0..=0x20ff | 0xfe20..=0xfe2f)
}

/// Lookalike letters folded to the ASCII letter they
/// impersonate: fullwidth, mathematical alphanumeric (by
/// range arithmetic over the repeating 52-letter styles),
/// circled/parenthesised/squared/regional forms, small
/// caps, and the Cyrillic/Greek letters that render as
/// Latin ones. Anything else passes through unchanged.
fn credential_confusable(c: char) -> char {
    let u = c as u32;
    match u {
        0xff01..=0xff5e => char::from_u32(u - 0xff01 + 0x21).unwrap_or(c),
        0x1d400..=0x1d6a5 => {
            let off = (u - 0x1d400) % 52;
            if off < 26 {
                char::from_u32('A' as u32 + off).unwrap_or(c)
            } else {
                char::from_u32('a' as u32 + off - 26).unwrap_or(c)
            }
        }
        0x1d7ce..=0x1d7ff => char::from_u32('0' as u32 + (u - 0x1d7ce) % 10).unwrap_or(c),
        0x24b6..=0x24cf => char::from_u32('A' as u32 + u - 0x24b6).unwrap_or(c),
        0x24d0..=0x24e9 => char::from_u32('a' as u32 + u - 0x24d0).unwrap_or(c),
        0x249c..=0x24b5 => char::from_u32('a' as u32 + u - 0x249c).unwrap_or(c),
        0x1f130..=0x1f149 => char::from_u32('A' as u32 + u - 0x1f130).unwrap_or(c),
        0x1f150..=0x1f169 => char::from_u32('A' as u32 + u - 0x1f150).unwrap_or(c),
        0x1f1e6..=0x1f1ff => char::from_u32('A' as u32 + u - 0x1f1e6).unwrap_or(c),
        0x2460..=0x2468 => char::from_u32('1' as u32 + u - 0x2460).unwrap_or(c),
        0x24ea => '0',
        0x00b9 => '1',
        0x00b2 => '2',
        0x00b3 => '3',
        0x2070 => '0',
        0x2074..=0x2079 => char::from_u32('4' as u32 + u - 0x2074).unwrap_or(c),
        0x2080..=0x2089 => char::from_u32('0' as u32 + u - 0x2080).unwrap_or(c),
        _ => match c {
            // Cyrillic lookalikes.
            '\u{0430}' => 'a',
            '\u{0435}' => 'e',
            '\u{043e}' => 'o',
            '\u{0440}' => 'p',
            '\u{0441}' => 'c',
            '\u{0443}' => 'y',
            '\u{0445}' => 'x',
            '\u{0456}' => 'i',
            '\u{0458}' => 'j',
            '\u{0455}' => 's',
            '\u{04bb}' => 'h',
            '\u{043a}' => 'k',
            '\u{043c}' => 'm',
            '\u{043d}' => 'h',
            '\u{0442}' => 't',
            '\u{0432}' => 'b',
            '\u{0410}' => 'A',
            '\u{0412}' => 'B',
            '\u{0415}' => 'E',
            '\u{041a}' => 'K',
            '\u{041c}' => 'M',
            '\u{041d}' => 'H',
            '\u{041e}' => 'O',
            '\u{0420}' => 'P',
            '\u{0421}' => 'C',
            '\u{0422}' => 'T',
            '\u{0425}' => 'X',
            '\u{0406}' => 'I',
            '\u{0408}' => 'J',
            '\u{0405}' => 'S',
            '\u{04ba}' => 'H',
            // Greek lookalikes.
            '\u{03b1}' => 'a',
            '\u{03b5}' => 'e',
            '\u{03b9}' => 'i',
            '\u{03ba}' => 'k',
            '\u{03bc}' => 'u',
            '\u{03bd}' => 'v',
            '\u{03bf}' => 'o',
            '\u{03c1}' => 'p',
            '\u{03c4}' => 't',
            '\u{03c5}' => 'u',
            '\u{03c7}' => 'x',
            '\u{03c9}' => 'w',
            '\u{0391}' => 'A',
            '\u{0392}' => 'B',
            '\u{0395}' => 'E',
            '\u{0397}' => 'H',
            '\u{0399}' => 'I',
            '\u{039a}' => 'K',
            '\u{039c}' => 'M',
            '\u{039d}' => 'N',
            '\u{039f}' => 'O',
            '\u{03a1}' => 'P',
            '\u{03a4}' => 'T',
            '\u{03a7}' => 'X',
            '\u{0396}' => 'Z',
            // Small caps and Latin lookalikes.
            '\u{1d00}' => 'a',
            '\u{1d03}' => 'b',
            '\u{1d04}' => 'c',
            '\u{1d05}' => 'd',
            '\u{1d07}' => 'e',
            '\u{a730}' => 'f',
            '\u{0262}' => 'g',
            '\u{029c}' => 'h',
            '\u{026a}' => 'i',
            '\u{1d0a}' => 'j',
            '\u{1d0b}' => 'k',
            '\u{029f}' => 'l',
            '\u{1d0d}' => 'm',
            '\u{0274}' => 'n',
            '\u{1d0f}' => 'o',
            '\u{1d18}' => 'p',
            '\u{0280}' => 'r',
            '\u{1d1b}' => 't',
            '\u{1d1c}' => 'u',
            '\u{1d20}' => 'v',
            '\u{1d21}' => 'w',
            '\u{028f}' => 'y',
            '\u{1d22}' => 'z',
            '\u{0131}' => 'i',
            '\u{017f}' => 's',
            '\u{0192}' => 'f',
            '\u{0251}' => 'a',
            '\u{0259}' => 'e',
            '\u{0254}' => 'o',
            '\u{028b}' => 'v',
            '\u{212a}' => 'K',
            '\u{212b}' => 'A',
            '\u{2126}' => 'O',
            '\u{00b5}' => 'u',
            '\u{00ba}' => 'o',
            '\u{00aa}' => 'a',
            '\u{2113}' => 'l',
            _ => c,
        },
    }
}

/// Word ranges (alphanumeric runs) in the spaced view, in
/// order. Byte ranges; the spaced view is valid UTF-8 and
/// every range starts/ends on a char boundary.
fn credential_word_ranges(spaced: &str) -> Vec<(usize, usize)> {
    let mut words = Vec::new();
    let mut start: Option<usize> = None;
    for (i, ch) in spaced.char_indices() {
        if ch.is_alphanumeric() {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            words.push((s, i));
        }
    }
    if let Some(s) = start {
        words.push((s, spaced.len()));
    }
    words
}

/// Credential key stems, folded form. The vocabulary is the
/// category; spelling variation is judged generatively by
/// the segment joining, tail rules, and leet matching below,
/// not by enumerating spellings. Identity/session stems
/// (`auth`, `session`, `login`, `username`, `user`, `pass`)
/// are credential-pair halves and judge the same way; their
/// ordinary derived words (`author`, `passage`, `useful`)
/// stand by the derivational-tail rule below.
const CREDENTIAL_STEMS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "pwd",
    "secret",
    "token",
    "apikey",
    "privatekey",
    "recoverykey",
    "recoverycode",
    "seedphrase",
    "mnemonic",
    "authorization",
    "cookie",
    "credential",
    "sessionkey",
    "sessionid",
    "authkey",
    "accesskey",
    "signingkey",
    "encryptionkey",
    "masterkey",
    "verificationcode",
    "otp",
    "cvv",
    "pin",
    "mfa",
    "2fa",
    "seed",
    "recovery",
    "backup",
    "wallet",
    "cert",
    "hash",
    "salt",
    "ssh",
    "gpg",
    "private",
    "keypair",
    "keystore",
    "verification",
    "auth",
    "session",
    "login",
    "username",
    "user",
    "pass",
];

/// Compound suffix vocabulary for a space-separated phrase
/// key (`token value:`, `secret keys:`): the phrase tail
/// must segment entirely into these suffixes, plurals, and
/// digit runs in any combination or order, so `cookies2`,
/// `credentials123`, and `password123s` judge like their
/// plural-only and digit-only twins, while an ordinary
/// phrase noun (`token count:`, `cookie recipe:`,
/// `password policy:`) stands.
const CREDENTIAL_SUFFIXES: &[&str] = &[
    "key",
    "value",
    "code",
    "secret",
    "token",
    "password",
    "credential",
    "auth",
    "hash",
    "salt",
    "seed",
    "phrase",
    "cert",
    "certificate",
    "pin",
    "otp",
    "session",
    "cookie",
    "signature",
    "private",
    "access",
    "refresh",
    "client",
    "id",
    "name",
    "user",
    "username",
    "login",
    "account",
    "bearer",
    "basic",
    "api",
    "data",
    "file",
    "text",
    "string",
    "field",
    "input",
    "entry",
    "material",
    "info",
    "details",
    "setting",
    "config",
    "env",
    "var",
    "variable",
    "header",
    "param",
    "parameter",
    "query",
    "form",
    "box",
    "prompt",
    "reset",
    "recovery",
    "master",
    "signing",
    "encryption",
];

/// Derivational suffixes that turn a stem into an ordinary
/// different word (`secretary`, `tokenizer`, `passwordless`,
/// `credentialed`, `author`, `authority`, `authentication`,
/// `passage`, `passenger`, `useful`, `user-friendly`): a
/// glued tail that segments entirely into a chain of these
/// (optionally followed by plural/digit material) is that
/// ordinary word and stands. Any other glued tail, however
/// spelled (`secretbanana`, `tokenbanana`,
/// `passwordbanana`, `cookies2`, `password123s`), is a
/// compound key tail and refuses: the judgement is by
/// morphological category, not by enumerating compound
/// spellings, and the fail-closed default covers tails
/// nobody listed.
const CREDENTIAL_DERIVATIONS: &[&str] = &[
    "arial", "ariat", "ary", "ization", "isation", "izer", "iser", "ized", "ised", "izing",
    "ising", "ize", "ise", "ism", "istic", "ist", "less", "ness", "fully", "ful", "ively", "ive",
    "ities", "ity", "or", "er", "est", "ed", "ing", "ally", "al", "ically", "ical", "ic", "age",
    "ence", "ency", "ent", "ance", "ancy", "ant", "ably", "able", "ibly", "ible", "ously", "ous",
    "eous", "ious", "ation", "tion", "sion", "ment", "enger", "friendly", "proof", "way",
    "ificate", "ified", "ifying", "ling", "ly", "y",
];

/// Whether `tail` is only plural/digit material in any
/// combination or order (`s`, `123`, `s123`, `123s`,
/// `es2`, `2es`): the generative tail shape, judged as a
/// category rather than enumerated spellings.
fn credential_plural_digit_tail(tail: &str) -> bool {
    let bytes = tail.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'0'..=b'9' => i += 1,
            b's' => i += 1,
            b'e' if bytes.get(i + 1) == Some(&b's') => i += 2,
            _ => return false,
        }
    }
    true
}

/// Whether a glued tail is an ordinary derived word: a
/// chain of derivational suffixes, optionally followed by
/// plural/digit material (`secretarys`, `tokenizers123`
/// stand as the derived word with a tail; `passwords123`
/// has no derivation and refuses).
fn credential_derived_tail(tail: &str) -> bool {
    // Reachable split points after one or more derivations.
    let mut reachable = vec![false; tail.len() + 1];
    reachable[0] = true;
    for i in 0..tail.len() {
        if !reachable[i] || !tail.is_char_boundary(i) {
            continue;
        }
        for suffix in CREDENTIAL_DERIVATIONS {
            if tail[i..].starts_with(suffix) {
                reachable[i + suffix.len()] = true;
            }
        }
    }
    (1..=tail.len()).any(|i| reachable[i] && credential_plural_digit_tail(&tail[i..]))
}

/// Whether a space-separated phrase tail segments entirely
/// into compound suffixes, plurals, and digit runs in any
/// combination or order. Dynamic programming over split
/// points; tails are field-capped by every caller.
fn credential_phrase_tail(tail: &str) -> bool {
    if tail.is_empty() {
        return true;
    }
    let mut reachable = vec![false; tail.len() + 1];
    reachable[0] = true;
    for i in 0..tail.len() {
        if !reachable[i] || !tail.is_char_boundary(i) {
            continue;
        }
        let rest = &tail[i..];
        if rest.starts_with(|c: char| c.is_ascii_digit()) {
            let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
            reachable[i + digits] = true;
        }
        if rest.starts_with('s') {
            reachable[i + 1] = true;
        }
        if rest.starts_with("es") {
            reachable[i + 2] = true;
        }
        for suffix in CREDENTIAL_SUFFIXES {
            if rest.starts_with(suffix) {
                reachable[i + suffix.len()] = true;
            }
        }
    }
    reachable[tail.len()]
}

/// Whether what follows a stem inside one key candidate
/// keeps it credential-shaped. Glued (one orthographic
/// word, or segments joined without spaces): every tail
/// except an ordinary derived word. Phrase (space-joined
/// segments): only a tail segmenting into the compound
/// suffix/plural/digit category, so ordinary phrases stand.
fn credential_tail(tail: &str, glued: bool) -> bool {
    if glued {
        !credential_derived_tail(tail)
    } else {
        credential_phrase_tail(tail)
    }
}

/// Wider-vocabulary stems that are also ordinary nouns
/// (`backup`, `hash`, `salt`, `private`, `seed`, ...): the
/// exact stem, a plural/digit tail, and a compound tail
/// segmenting into the credential-suffix category refuse
/// (`backup=`, `backup_key=`, `walletseed=`, `pin123=`),
/// but an ordinary compound tail stands, so ordinary
/// identifiers carrying the word as one segment
/// (`CRABBY_BACKUP_HOOK_ID=show`, `hashbrown=`) are not
/// credential material. Strong stems (`password`,
/// `secret`, `token`, ...) keep the any-glued-tail rule.
const CREDENTIAL_WIDE_STEMS: &[&str] = &[
    "pin",
    "mfa",
    "2fa",
    "seed",
    "recovery",
    "backup",
    "wallet",
    "cert",
    "hash",
    "salt",
    "ssh",
    "gpg",
    "private",
    "keypair",
    "keystore",
    "verification",
];

fn credential_stem_tail(stem: &str, tail: &str, glued: bool) -> bool {
    if CREDENTIAL_WIDE_STEMS.contains(&stem) {
        tail.is_empty() || credential_phrase_tail(tail)
    } else {
        credential_tail(tail, glued)
    }
}

/// Leet equivalence for one stem letter against a candidate
/// character: the digit/symbol spellings readers substitute.
fn credential_leet_eq(stem: char, cand: char) -> bool {
    cand == stem
        || matches!(
            (stem, cand),
            ('a', '4')
                | ('e', '3')
                | ('i', '1')
                | ('l', '1')
                | ('o', '0')
                | ('s', '5')
                | ('t', '7')
                | ('g', '9')
                | ('b', '8')
                | ('z', '2')
        )
}

/// Whether one folded key candidate (segments joined,
/// lowercased) is a credential key. The earliest stem
/// occurrence governs, longest stem first at that position
/// (so `passwordless` judges by `password` + derivation,
/// not by the shorter `pass` inside it, and
/// `secretpasswordless` judges by `secret`), exact or
/// leet-spelled, with any prefix (`mypassword`,
/// `dbpassword`). Candidates past 2048 chars (no caller
/// field is anywhere near) are checked at their ends only,
/// keeping the scan linear.
fn credential_key_candidate(cand: &str, glued: bool) -> bool {
    if cand.len() > 2048 {
        let mut head_end = 128;
        while !cand.is_char_boundary(head_end) {
            head_end -= 1;
        }
        let mut tail_start = cand.len() - 128;
        while !cand.is_char_boundary(tail_start) {
            tail_start += 1;
        }
        let head = &cand[..head_end];
        let tail = &cand[tail_start..];
        return CREDENTIAL_STEMS.iter().any(|stem| {
            head.starts_with(stem) && credential_stem_tail(stem, &head[stem.len()..], glued)
                || tail.ends_with(stem)
        });
    }
    let chars: Vec<char> = cand.chars().collect();
    // (start, stem, tail) of the governing occurrence.
    let mut governing: Option<(usize, &'static str, String)> = None;
    let mut consider = |start: usize, stem: &'static str, tail: String| {
        let better = match &governing {
            None => true,
            Some((s, l, _)) => start < *s || (start == *s && stem.len() > l.len()),
        };
        if better {
            governing = Some((start, stem, tail));
        }
    };
    for stem in CREDENTIAL_STEMS {
        if let Some(pos) = cand.find(stem) {
            consider(
                cand[..pos].chars().count(),
                stem,
                cand[pos + stem.len()..].to_string(),
            );
        }
        if chars.len() >= stem.len() && cand.bytes().any(|b| b.is_ascii_digit()) {
            for i in 0..=chars.len() - stem.len() {
                if stem
                    .chars()
                    .enumerate()
                    .all(|(k, sc)| credential_leet_eq(sc, chars[i + k]))
                {
                    let tail: String = chars[i + stem.len()..].iter().collect();
                    consider(i, stem, tail);
                }
            }
        }
    }
    match governing {
        Some((_, stem, tail)) => credential_stem_tail(stem, &tail, glued),
        None => false,
    }
}

/// Join the last `count` words ending at `last` into one
/// key candidate, if every separator between them is
/// key-internal (space, dash, underscore, dot, plus, comma,
/// slash, or the leet symbols @/$/! which fold to a/s/i).
/// Also reports whether the join is glued (no space in any
/// separator): a glued join judges by the compound-tail
/// category, a space join by the phrase category. Returns
/// None when a separator breaks the key.
fn credential_join_key(
    spaced: &str,
    words: &[(usize, usize)],
    last: usize,
    count: usize,
) -> Option<(String, bool)> {
    if count == 0 || last + 1 < count {
        return None;
    }
    let first = last + 1 - count;
    let mut glued = true;
    for k in first..last {
        let sep = &spaced[words[k].1..words[k + 1].0];
        if sep.len() > 4
            || !sep.chars().all(|c| {
                matches!(
                    c,
                    ' ' | '-' | '_' | '.' | '+' | ',' | '/' | '\\' | '@' | '$' | '!' | '\u{2022}'
                )
            })
        {
            return None;
        }
        if sep.contains(' ') {
            glued = false;
        }
    }
    let raw = &spaced[words[first].0..words[last].1];
    let mut cand = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '@' => cand.push('a'),
            '$' => cand.push('s'),
            '!' => cand.push('i'),
            c if c.is_alphanumeric() => cand.push(c.to_ascii_lowercase()),
            _ => {}
        }
    }
    Some((cand, glued))
}

/// Whether what follows a key word is an assignment shape:
/// any punctuation separator carrying a value, judged by
/// category rather than by enumerating separator spellings
/// (`=`, `:`, `=>`, `->`, `|`, `;`, `/`, `\`, `#`, `?`,
/// `&`, `+`, `~`, and the rest of the punctuation class all
/// introduce a value the same way). Sentence punctuation
/// with no glued value (`password. Policy`, `password,
/// policy`, a trailing `password?`), a possessive
/// (`password's policy`), a quoted or parenthesised word
/// with no assignment after it (`"password"`,
/// `password (policy)`), a placeholder (`<password>`), and
/// a path segment (`/home/user/Documents`, where the slash
/// after the stem is a path separator, not an assignment)
/// stand. An email-shaped value after `@`
/// (`user@example.com`) stands; `password@abc` refuses.
fn credential_assignment_after(spaced: &str, word_start: usize, word_end: usize) -> bool {
    let rest = &spaced[word_end..];
    let after_spaces = rest.trim_start_matches(' ');
    let had_space = after_spaces.len() != rest.len();
    // Punctuation run directly after the word (allowing
    // leading spaces): maximal run of ASCII punctuation
    // plus the unicode-separator sentinel the fold emits,
    // so a unicode punctuation separator carrying a value
    // judges like its ASCII twin.
    let run_len: usize = after_spaces
        .chars()
        .take_while(|c| c.is_ascii_punctuation() || *c == '\u{2022}')
        .map(|c| c.len_utf8())
        .sum();
    if run_len == 0 {
        return false;
    }
    let run = &after_spaces[..run_len];
    let value = after_spaces[run_len..].trim_start_matches(' ');
    // `=`/`:` anywhere in the run is an assignment even
    // with no value yet (`password=`, `"password":`,
    // `password+=`, `password=>`).
    if run.contains(['=', ':']) {
        return true;
    }
    // No value material after the punctuation: sentence
    // punctuation, a closing quote/bracket, a placeholder.
    let Some(first) = value.chars().next() else {
        return false;
    };
    if matches!(first, ')' | ']' | '}' | '>' | '.' | ',' | ';' | '!' | '?') {
        return false;
    }
    // A closing delimiter after the word is punctuation
    // around it, not an assignment (`(password) policy`,
    // `[password] notes`); `>` closes only a placeholder
    // (`<password> policy`), elsewhere it is an operator
    // (`password>abc`).
    if run.chars().all(|c| matches!(c, ')' | ']' | '}'))
        || (run == ">" && spaced[..word_start].ends_with('<'))
    {
        return false;
    }
    // A closing quote followed by a space is a quoted word
    // in prose (`"password" policy`); a quote glued to a
    // value refuses (`password"abc"`).
    if run.chars().all(|c| matches!(c, '"' | '\'' | '`'))
        && after_spaces[run_len..].starts_with(' ')
    {
        return false;
    }
    // Weak joiners alone are key-internal spelling, not an
    // assignment (`token-count`, `token_count`,
    // `password.txt`, a list `password,token`); they judge
    // when an assignment follows the joined key. A spaced
    // weak joiner is prose (`password - policy`).
    if run.chars().all(|c| matches!(c, '-' | '_' | '.' | ',')) {
        return false;
    }
    // Possessive/contraction: `password's policy` stands;
    // `password's: abc` is an assignment and refuses.
    if run == "'" && (value.starts_with('s') || value.starts_with('S')) {
        let after_s = &value[1..];
        return after_s.starts_with(['=', ':']);
    }
    // Quoted word or parenthetical after a space stands
    // (`password "policy"`, `password (policy)`); glued
    // quote/bracket carrying a value refuses
    // (`password"abc"`, `password(abc)`).
    if had_space
        && run
            .chars()
            .all(|c| matches!(c, '"' | '\'' | '`' | '(' | '[' | '{'))
    {
        return false;
    }
    // Path segment: a slash/backslash separator after a
    // word that is itself a path segment is a path, not an
    // assignment (`/home/user/Documents`,
    // `https://example.com/token/abc`).
    if run.chars().all(|c| matches!(c, '/' | '\\')) && spaced[..word_start].ends_with(['/', '\\']) {
        return false;
    }
    // Email-shaped `@` value stands (`user@example.com`);
    // a bare host after `@` refuses (`password@abc`).
    if run == "@" {
        let host: &str = value
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '.')))
            .next()
            .unwrap_or("");
        if let Some((_, tld)) = host.rsplit_once('.') {
            if tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()) {
                return false;
            }
        }
    }
    true
}

/// Stem carrying an assignment (any punctuation separator
/// carrying a value, quoted/JSON forms), or a `--stem
/// value` flag form. The key is the word before the
/// assignment joined with up to two key-internal segments
/// before it, so `api key = x`, `x-api-key: x`, and
/// `client secret: x` judge by the same candidate as
/// `apikey=x`.
fn credential_stem_assignment(spaced: &str, words: &[(usize, usize)]) -> bool {
    for (i, &(start, end)) in words.iter().enumerate() {
        if credential_assignment_after(spaced, start, end) {
            for count in 1..=3 {
                if let Some((cand, glued)) = credential_join_key(spaced, words, i, count) {
                    if credential_key_candidate(&cand, glued) {
                        return true;
                    }
                }
            }
        }
        // Flag form: `--token value`, `--api-key value`. A
        // bare flag with no value, or followed by another
        // flag, stands (documentation of the flag name).
        if spaced[..start].ends_with("--") {
            let mut last = i;
            while last + 1 < words.len() && last + 1 - i < 3 {
                let sep = &spaced[words[last].1..words[last + 1].0];
                if sep.is_empty()
                    || sep.len() > 2
                    || !sep.chars().all(|c| matches!(c, '-' | '_' | '.'))
                {
                    break;
                }
                last += 1;
            }
            let after = spaced[words[last].1..].trim_start_matches(' ');
            let has_value = !after.is_empty()
                && !after.starts_with("--")
                && !after.starts_with([',', ';', ')', ']', '}']);
            if has_value {
                for count in 1..=(last + 1 - i) {
                    // Join forwards from the flag word; flag
                    // segments are glued key spelling.
                    let raw = &spaced[words[i].0..words[i + count - 1].1];
                    let cand: String = raw
                        .chars()
                        .filter(|c| c.is_alphanumeric())
                        .map(|c| c.to_ascii_lowercase())
                        .collect();
                    if credential_key_candidate(&cand, true) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Whether a word is ordinary-word-shaped: at least four
/// letters, all lowercase or capitalised, carrying a vowel.
/// Long words must also be pronounceable-shaped (vowel
/// density and consonant runs in the ordinary range), so
/// `tokenization` and `authentication` stand as the words
/// they are while a long letter run with no word shape
/// (`abcdefghijkl`) refuses: the judgement is word shape,
/// not a finite length window. Short values, mixed case,
/// and symbol-bearing values are not ordinary words.
fn credential_ordinary_word(word: &str) -> bool {
    if word.len() < 4 || !word.bytes().all(|b| b.is_ascii_alphabetic()) {
        return false;
    }
    let lower = word.to_ascii_lowercase();
    if word != lower
        && !(word.as_bytes()[0].is_ascii_uppercase()
            && word[1..].bytes().all(|b| b.is_ascii_lowercase()))
    {
        return false;
    }
    let vowels = lower
        .bytes()
        .filter(|b| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u'))
        .count();
    if vowels == 0 {
        return false;
    }
    if word.len() > 10 {
        if vowels * 3 < word.len() {
            return false;
        }
        let mut run = 0;
        for b in lower.bytes() {
            if matches!(b, b'a' | b'e' | b'i' | b'o' | b'u') {
                run = 0;
            } else {
                run += 1;
                if run > 3 {
                    return false;
                }
            }
        }
    }
    true
}

/// Whether a scheme value is ordinary-word-shaped rather
/// than credential-shaped: an ordinary word (`bonds`,
/// `training`, `tokenization`), a masked placeholder, or
/// such a word with a digit tail (`training123456`,
/// `bonds123456`) for either scheme. There is no
/// token-length bar in either direction.
fn credential_scheme_value_benign(value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    if value.len() >= 2
        && value
            .chars()
            .all(|c| matches!(c, '*' | 'x' | 'X' | '-' | '.' | '_' | '\u{2022}'))
    {
        return true;
    }
    let letters = value
        .bytes()
        .take_while(|b| b.is_ascii_alphabetic())
        .count();
    let (word, tail) = value.split_at(letters);
    credential_ordinary_word(word) && (tail.is_empty() || tail.bytes().all(|b| b.is_ascii_digit()))
}

/// Auth scheme carrying a value, judged by word boundaries:
/// `bearer`/`basic` as a whole word followed by a value
/// that is not ordinary-word-shaped, or glued to a tail
/// that is not an ordinary word (`bearerbonds` and
/// `bearertokenization` are the scheme word glued to an
/// ordinary word and stand, as `basically` does;
/// `bearerabc123` is a glued value and refuses). The scheme
/// word alone, or followed by an ordinary word or a
/// redaction placeholder, stands.
fn credential_scheme(spaced: &str, words: &[(usize, usize)]) -> bool {
    for &(start, end) in words {
        let lower = spaced[start..end].to_ascii_lowercase();
        for scheme in ["bearer", "basic"] {
            if lower == scheme {
                let rest = spaced[end..].trim_start_matches(' ');
                let rest = match rest.strip_prefix([':', '=', '-', '_']) {
                    Some(r) => r.trim_start_matches(' '),
                    None => rest,
                };
                // Redaction placeholders stand.
                if rest.starts_with(['<', '[', '{', '*']) {
                    continue;
                }
                let rest = rest.strip_prefix(['"', '\'']).unwrap_or(rest);
                let value: &str = rest
                    .split([
                        ' ', ',', ';', '(', ')', '[', ']', '{', '}', '<', '>', '"', '\'',
                    ])
                    .next()
                    .unwrap_or("");
                let value = value.trim_end_matches(['.', '!', '?']);
                if !credential_scheme_value_benign(value) {
                    return true;
                }
            } else if let Some(tail) = lower.strip_prefix(scheme) {
                if tail != "s" && !credential_ordinary_word(tail) {
                    return true;
                }
            }
        }
    }
    false
}

/// PEM private-key header shape, judged by word boundaries:
/// `begin` as a whole word, up to three key-type words,
/// then `private key` (glued `privatekey`, plural, optional
/// `block`), closing with any terminator punctuation, end
/// of text, or key material that is not an ordinary word —
/// or dash runs around the header. The header words may
/// also be glued into one word (`beginprivatekey`,
/// `beginrsaprivatekey`). Prose (`begin private key
/// management`, `beginner private key notes`) stands: a
/// following ordinary word is prose, not key material.
fn credential_pem(spaced: &str, words: &[(usize, usize)]) -> bool {
    let lowers: Vec<String> = words
        .iter()
        .map(|&(s, e)| spaced[s..e].to_ascii_lowercase())
        .collect();
    let dash_before = |pos: usize| spaced[..pos].trim_end_matches(' ').ends_with("---");
    // Whether what follows the header word at `after_word`
    // closes a header rather than continuing prose.
    let header_closes = |after_word: usize, begin_pos: usize| -> bool {
        if dash_before(begin_pos) {
            return true;
        }
        let after = spaced[words[after_word].1..].trim_start_matches(' ');
        if after.is_empty() {
            return true;
        }
        // Any terminator punctuation closes the header
        // (`begin private key.`, `...key,`, `...key;`,
        // `...key:`, `...key-----`).
        if after.starts_with(|c: char| c.is_ascii_punctuation()) {
            return true;
        }
        // A following token that is not an ordinary word is
        // key material, not prose (`begin private key
        // MIIEvQIBADANBg`); an ordinary word is prose
        // (`begin private key management`).
        let token: &str = after
            .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')))
            .next()
            .unwrap_or("");
        !credential_ordinary_word(token)
    };
    for i in 0..words.len() {
        // Glued header in one word: `beginprivatekey`,
        // `beginrsaprivatekeys`, `beginprivatekeyblock`.
        if let Some(rest) = lowers[i].strip_prefix("begin") {
            if (rest.ends_with("privatekey")
                || rest.ends_with("privatekeys")
                || rest.ends_with("privatekeyblock"))
                && header_closes(i, words[i].0)
            {
                return true;
            }
        }
        if lowers[i] == "begin" {
            // Scan key-type words for `private key` in any
            // segment spelling: two words, glued, plural.
            let mut j = i + 1;
            while j < words.len() && j <= i + 4 {
                let key_end = if lowers[j] == "private"
                    && j + 1 < words.len()
                    && matches!(lowers[j + 1].as_str(), "key" | "keys" | "keyblock")
                {
                    Some(j + 1)
                } else if matches!(
                    lowers[j].as_str(),
                    "privatekey" | "privatekeys" | "privatekeyblock"
                ) {
                    Some(j)
                } else {
                    None
                };
                if let Some(mut after_word) = key_end {
                    let gaps_ok = (i..after_word).all(|k| {
                        spaced[words[k].1..words[k + 1].0]
                            .chars()
                            .all(|c| c == ' ' || c.is_ascii_punctuation())
                    });
                    if gaps_ok {
                        if after_word + 1 < words.len() && lowers[after_word + 1] == "block" {
                            after_word += 1;
                        }
                        if header_closes(after_word, words[i].0) {
                            return true;
                        }
                    }
                }
                j += 1;
            }
        }
        // Dash-framed `private key`/`privatekey` with no
        // `begin` word.
        let key_end = if lowers[i] == "private"
            && i + 1 < words.len()
            && matches!(lowers[i + 1].as_str(), "key" | "keys")
        {
            Some(i + 1)
        } else if matches!(lowers[i].as_str(), "privatekey" | "privatekeys") {
            Some(i)
        } else {
            None
        };
        if let Some(after_word) = key_end {
            if dash_before(words[i].0)
                && spaced[words[after_word].1..]
                    .trim_start_matches(' ')
                    .starts_with('-')
            {
                return true;
            }
        }
    }
    false
}

/// URL userinfo in any authority spelling: scheme or
/// protocol-relative, forward- or backslash-authority, or
/// bare `user:pass@host`. '@' in a path, an empty authority
/// (`notes // see @home`), a glued non-authority (`a//b@c`),
/// and a plain mailto stand.
fn credential_url(spaced: &str) -> bool {
    let lower = spaced.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let authority_end = |from: usize| -> usize {
        let mut e = from;
        while e < bytes.len()
            && !matches!(
                bytes[e],
                b'/' | b'\\'
                    | b'?'
                    | b'#'
                    | b' '
                    | b'"'
                    | b'\''
                    | b'<'
                    | b'>'
                    | b'('
                    | b')'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b'|'
            )
        {
            e += 1;
        }
        e
    };
    let authority_shaped = |authority: &str, scheme: bool, boundary: bool| -> bool {
        let Some((userinfo, _host)) = authority.rsplit_once('@') else {
            return false;
        };
        if userinfo.is_empty() {
            return false;
        }
        scheme || userinfo.contains(':') || boundary
    };
    let mut i = 0;
    while i + 1 < bytes.len() {
        let pair = &bytes[i..i + 2];
        if pair == b"//" || pair == b"\\\\" {
            // Skip the whole slash run; what precedes it
            // decides scheme/boundary/glued.
            let mut a = i + 2;
            while a < bytes.len() && (bytes[a] == b'/' || bytes[a] == b'\\') {
                a += 1;
            }
            let before = if i == 0 { None } else { Some(bytes[i - 1]) };
            let scheme = before == Some(b':') && {
                let mut s = i - 1;
                while s > 0
                    && (bytes[s - 1].is_ascii_alphanumeric()
                        || matches!(bytes[s - 1], b'+' | b'-' | b'.'))
                {
                    s -= 1;
                }
                s < i - 1 && bytes[s].is_ascii_alphabetic()
            };
            let boundary = match before {
                None => true,
                Some(b) => !b.is_ascii_alphanumeric() && b != b'/' && b != b'\\',
            };
            let authority = &lower[a..authority_end(a)];
            if authority_shaped(authority, scheme, boundary) {
                return true;
            }
            i = a;
            continue;
        }
        if (pair == b":/" || pair == b":\\")
            && !matches!(bytes.get(i + 2), Some(b'/') | Some(b'\\'))
        {
            // Single-slash scheme authority (`https:\...`).
            let mut s = i;
            while s > 0
                && (bytes[s - 1].is_ascii_alphanumeric()
                    || matches!(bytes[s - 1], b'+' | b'-' | b'.'))
            {
                s -= 1;
            }
            if s < i && bytes[s].is_ascii_alphabetic() {
                let a = i + 2;
                let authority = &lower[a..authority_end(a)];
                if authority_shaped(authority, true, true) {
                    return true;
                }
            }
        }
        i += 1;
    }
    // Bare `user:pass@host` with no slashes at all, judged
    // by shape: a user word, a colon, a password segment,
    // '@', and any host at all — a single label
    // (`user:pass@host`, `user:pass@localhost`), an IP
    // literal (`user:pass@127.0.0.1`, `user:pass@[::1]`), or
    // a dotted name; there is no dotted-host bar. Whatever
    // precedes the user (a scheme colon in
    // `https:user:pass@host`, a path slash) does not change
    // the shape. A known non-credential URI scheme
    // (`mailto:team@host`) is the same shape with a benign
    // reading and stands; any other word before the colon
    // is judged as the user, fail-closed (`note:bob@host`
    // reads as credentials, pinned in tests).
    for (at, _) in lower.match_indices('@') {
        let mut p = at;
        while p > 0
            && (bytes[p - 1].is_ascii_alphanumeric()
                || matches!(bytes[p - 1], b'-' | b'.' | b'_' | b'~'))
        {
            p -= 1;
        }
        if p == at || p == 0 || bytes[p - 1] != b':' {
            continue;
        }
        let colon = p - 1;
        let mut u = colon;
        while u > 0
            && (bytes[u - 1].is_ascii_alphanumeric() || matches!(bytes[u - 1], b'-' | b'.' | b'_'))
        {
            u -= 1;
        }
        if u == colon || !bytes[u].is_ascii_alphabetic() {
            continue;
        }
        let user = &lower[u..colon];
        if matches!(user, "mailto" | "tel" | "sms" | "geo" | "urn" | "doi") {
            continue;
        }
        // Bracketed IP-literal host.
        if bytes.get(at + 1) == Some(&b'[') {
            if lower[at + 1..].contains(']') {
                return true;
            }
            continue;
        }
        let mut h = at + 1;
        while h < bytes.len()
            && (bytes[h].is_ascii_alphanumeric() || matches!(bytes[h], b'-' | b'.'))
        {
            h += 1;
        }
        let host = lower[at + 1..h].trim_end_matches('.');
        if !host.is_empty() && !host.starts_with(['.', '-']) {
            return true;
        }
    }
    false
}

/// Canonical recorded-text guard the office record models
/// share: refuse empty/padded, over-long, control/format,
/// credential-shaped, and URL-credential text, verbatim.
pub fn valid_record_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("{what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("{what} over {max} chars; refusing"));
    }
    // Canonical invisible/format set (incl. noncharacters):
    // a recorded identity must not visually impersonate
    // another or hide credential material from review.
    let format = |c: char| {
        (c as u32 & 0xffff) >= 0xfffe
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{061c}'
                | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{13430}'..='\u{1343f}'
                | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}')
    };
    if text.chars().any(|c| {
        c.is_control() || c == '|' || c == ';' || format(c) || (c.is_whitespace() && c != ' ')
    }) {
        return Err(format!("{what} holds control or format characters"));
    }
    // Credential scan on a normalized copy: fullwidth ASCII
    // folded, lowercased, whitespace removed, so
    // "password = x" and fullwidth spellings cannot slip a
    // secret into a recorded model past the plain patterns.
    let lower: String = text
        .chars()
        .map(|c| {
            let u = c as u32;
            if (0xff01..=0xff5e).contains(&u) {
                char::from_u32(u - 0xfee0).unwrap_or(c)
            } else {
                c
            }
        })
        .collect::<String>()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    for marker in [
        "password=",
        "password:",
        "passwd=",
        "passwd:",
        "pwd=",
        "pwd:",
        "token=",
        "token:",
        "secret=",
        "secret:",
        "api_key=",
        "api_key:",
        "apikey=",
        "apikey:",
        "api-key=",
        "api-key:",
        "access_token",
        "refresh_token",
        "client_secret",
        "authorization:",
        "cookie:",
        "privatekey",
        "private_key",
        "-----begin",
        "bearer",
    ] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    // URL credentials, with or without a scheme: an authority
    // carrying '@' (or an encoded separator) before the path.
    for marker in ["://", "//"] {
        if let Some(pos) = lower.find(marker) {
            let authority = lower[pos + marker.len()..].split('/').next().unwrap_or("");
            if authority.contains('@') || authority.contains("%40") {
                return Err(format!(
                    "{what} carries URL credentials; refusing to store secrets"
                ));
            }
        }
    }
    if credential_shaped(text) {
        return Err(format!(
            "{what} carries credential-shaped material; refusing to store secrets"
        ));
    }
    Ok(())
}

/// Short-parameter recorded-text guard variant the office
/// formula/text models share: same refusals as
/// [`valid_record_text`], with its separator and
/// URL-credential error wording preserved verbatim.
pub fn valid_record_text_short(t: &str, w: &str, m: usize) -> Result<(), String> {
    if t.trim().is_empty() || t.trim() != t {
        return Err(format!("{w} is empty or padded"));
    }
    if t.chars().count() > m {
        return Err(format!("{w} over {m} chars; refusing"));
    }
    // Canonical invisible/format set (incl. noncharacters):
    // a recorded identity must not visually impersonate
    // another or hide credential material from review.
    let format = |c: char| {
        (c as u32 & 0xffff) >= 0xfffe
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{061c}'
                | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{13430}'..='\u{1343f}'
                | '\u{fdd0}'..='\u{fdef}' | '\u{fff0}'..='\u{fff8}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}' | '\u{fffc}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e007f}' | '\u{e0100}'..='\u{e01ef}')
    };
    if t.chars().any(|c| {
        c.is_control() || c == '|' || c == ';' || format(c) || (c.is_whitespace() && c != ' ')
    }) {
        return Err(format!("{w} holds control or separator characters"));
    }
    // Credential scan on a normalized copy: fullwidth ASCII
    // folded, lowercased, whitespace removed, so
    // "password = x" and fullwidth spellings cannot slip a
    // secret into a recorded model past the plain patterns.
    let l: String = t
        .chars()
        .map(|c| {
            let u = c as u32;
            if (0xff01..=0xff5e).contains(&u) {
                char::from_u32(u - 0xfee0).unwrap_or(c)
            } else {
                c
            }
        })
        .collect::<String>()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    for x in [
        "password=",
        "password:",
        "passwd=",
        "passwd:",
        "pwd=",
        "pwd:",
        "token=",
        "token:",
        "secret=",
        "secret:",
        "api_key=",
        "api_key:",
        "apikey=",
        "apikey:",
        "api-key=",
        "api-key:",
        "access_token",
        "refresh_token",
        "client_secret",
        "authorization:",
        "cookie:",
        "privatekey",
        "private_key",
        "-----begin",
        "bearer",
    ] {
        if l.contains(x) {
            return Err(format!(
                "{w} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    // URL credentials, with or without a scheme: an authority
    // carrying '@' (or an encoded separator) before the path.
    for marker in ["://", "//"] {
        if let Some(p) = l.find(marker) {
            let a = l[p + marker.len()..].split('/').next().unwrap_or("");
            if a.contains('@') || a.contains("%40") {
                return Err(format!("{w} carries URL credentials; refusing"));
            }
        }
    }
    if credential_shaped(t) {
        return Err(format!(
            "{w} carries credential-shaped material; refusing to store secrets"
        ));
    }
    Ok(())
}

/// Store recorded-text guard variant the store record models
/// share: refuse empty/padded, over-long, control/format/
/// separator, credential-shaped, and URL-credential text,
/// with its plain-lowercase marker scan preserved verbatim.
pub fn valid_store_text(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("{what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("{what} over {max} chars; refusing"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || is_format_char(c) || c == '|' || c == ';')
    {
        return Err(format!("{what} holds control or separator characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in [
        "password=",
        "password:",
        "token=",
        "secret=",
        "api_key=",
        "apikey=",
        "private key",
        "bearer ",
    ] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries credential-shaped material; refusing to store secrets"
            ));
        }
    }
    // URL userinfo (scheme://user:pass@host) is credential-shaped.
    if let Some(pos) = lower.find("://") {
        let rest = &lower[pos + 3..];
        let authority = rest.split('/').next().unwrap_or("");
        if authority.contains('@') {
            return Err(format!(
                "{what} carries URL credentials; refusing to store secrets"
            ));
        }
    }
    if credential_shaped(text) {
        return Err(format!(
            "{what} carries credential-shaped material; refusing to store secrets"
        ));
    }
    Ok(())
}

/// Short store recorded-text guard variant the remaining store
/// record models share: refuse empty/padded, over-long, and
/// control/format/separator text, with its five-marker scan and
/// marker-naming refusal preserved verbatim, layered over the
/// shared credential judgement like every other guard (the
/// earlier no-URL/no-bearer divergence is closed).
pub fn valid_store_text_short(text: &str, what: &str, max: usize) -> Result<(), String> {
    if text.trim().is_empty() || text.trim() != text {
        return Err(format!("{what} is empty or padded"));
    }
    if text.chars().count() > max {
        return Err(format!("{what} over {max} chars; refusing"));
    }
    if text
        .chars()
        .any(|c| c.is_control() || is_format_char(c) || c == '|' || c == ';')
    {
        return Err(format!("{what} holds control or separator characters"));
    }
    let lower = text.to_ascii_lowercase();
    for marker in ["password=", "token=", "secret=", "api_key=", "private key"] {
        if lower.contains(marker) {
            return Err(format!(
                "{what} carries {marker} material; refusing to store secrets"
            ));
        }
    }
    if credential_shaped(text) {
        return Err(format!(
            "{what} carries credential-shaped material; refusing to store secrets"
        ));
    }
    Ok(())
}

/// RFC 5545 folding at 75 octets, UTF-8 boundary safe.
pub fn fold_line(line: &str, out: &mut String) {
    let mut rest = line;
    let mut first = true;
    loop {
        let budget = if first { 75 } else { 74 };
        if rest.len() <= budget {
            if !first {
                out.push(' ');
            }
            out.push_str(rest);
            out.push_str("\r\n");
            return;
        }
        let mut cut = budget;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        if !first {
            out.push(' ');
        }
        out.push_str(&rest[..cut]);
        out.push_str("\r\n");
        rest = &rest[cut..];
        first = false;
    }
}

/// UTF-8 sequence length implied by a leading byte.
pub fn utf8_len(first: u8) -> usize {
    if first < 0x80 {
        1
    } else if first >> 5 == 0b110 {
        2
    } else if first >> 4 == 0b1110 {
        3
    } else {
        4
    }
}

/// Strip control characters, cap at `max` chars, and trim.
pub fn clean_line(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Advance `pos` past JSON whitespace (space, tab, LF, CR).
pub fn skip_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r') {
        pos += 1;
    }
    pos
}

/// Collect `args` as UTF-8 strings, rejecting any non-UTF-8 argument.
pub fn utf8_args<I: Iterator<Item = std::ffi::OsString>>(args: I) -> Result<Vec<String>, String> {
    args.map(|a| {
        a.into_string()
            .map_err(|_| "argument is not valid UTF-8".to_string())
    })
    .collect()
}

/// Return `s` escaped for JSON output, without surrounding quotes.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Append `s` to `out` as a quoted, escaped JSON string.
pub fn write_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Append `s` to `out` as a quoted, escaped JSON string, using the short
/// `\b` and `\f` escapes for backspace and form feed.
pub fn write_json_string_with_bf(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Return `s` as a quoted, escaped JSON string.
pub fn json_quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Percent-encode `s` for a URL, leaving unreserved bytes as-is.
pub fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// RFC 8187/5987 attr-char percent-encoding, as used for
/// Digest `username*` / DAV userinfo values: attr-chars pass
/// through, every other byte is `%XX` uppercase hex.
pub fn percent_encode_attr(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        let attr_char = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'!' | b'#' | b'$' | b'&' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
            );
        if attr_char {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Lossy percent-decoding: `%XX` hex escapes become bytes,
/// anything else (including a bare `%` or a truncated
/// escape) passes through literally, and the result is
/// decoded as UTF-8 with replacement. Byte-based, so an
/// escape splitting a multi-byte char never panics.
/// Matching the browser library and app migration copies
/// this replaces; signed escapes (`%+f`) stay literal here.
pub fn percent_decode_lossy(s: &str) -> String {
    percent_decode_lossy_inner(s, false, false)
}

/// [`percent_decode_lossy`] with `+` read as a space, for
/// form/query-style values.
pub fn percent_decode_plus_lossy(s: &str) -> String {
    percent_decode_lossy_inner(s, true, false)
}

/// [`percent_decode_lossy`] for copies that parsed the two
/// characters after `%` with `u8::from_str_radix(.., 16)`
/// and no hex-digit guard: that parser accepts a leading
/// `+`, so a signed escape such as `%+f` decodes to the
/// single byte 0x0f instead of staying literal. Matching
/// the mail PGP and core net copies this replaces.
pub fn percent_decode_signed_lossy(s: &str) -> String {
    percent_decode_lossy_inner(s, false, true)
}

/// [`percent_decode_signed_lossy`] with `+` read as a
/// space. Matching the mail interop and list-header
/// copies this replaces, signed escapes included.
pub fn percent_decode_plus_signed_lossy(s: &str) -> String {
    percent_decode_lossy_inner(s, true, true)
}

fn percent_decode_lossy_inner(s: &str, plus_as_space: bool, signed_escape: bool) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let decoded = if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
            match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(hi), Some(lo)) => Some(hi * 16 + lo),
                // from_str_radix on a two-character slice also
                // accepts "+X" for a hex digit X, value X.
                _ if signed_escape && bytes[i + 1] == b'+' => hex(bytes[i + 2]),
                _ => None,
            }
        } else {
            None
        };
        if let Some(v) = decoded {
            out.push(v);
            i += 3;
        } else {
            out.push(if plus_as_space && bytes[i] == b'+' {
                b' '
            } else {
                bytes[i]
            });
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Bounded flat-JSON string field reader. Copies at most
/// `max_bytes`: with `truncate` the copy stops there
/// (display-only error text); without it an over-long
/// value is refused whole (`None`) as soon as the cap is
/// exceeded, without scanning or copying the rest of a
/// hostile value. Handles `\"` and `\` escapes; nested
/// objects are not expected in token responses.
pub fn json_string(json: &str, key: &str, max_bytes: usize, truncate: bool) -> Option<String> {
    let needle = format!("\"{key}\"");
    let at = json.find(&needle)? + needle.len();
    let rest = json[at..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        let c = match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => '\n',
                't' => '\t',
                'r' => '\r',
                other => other,
            },
            c => c,
        };
        if out.len() + c.len_utf8() > max_bytes {
            return if truncate { Some(out) } else { None };
        }
        out.push(c);
    }
    None
}

/// Bounded flat-JSON integer field reader. An i64 needs at
/// most 20 chars; a longer digit run is not a valid i64,
/// so collection stops at 21 chars instead of copying a
/// hostile megabyte digit run just to fail parsing.
pub fn json_number(json: &str, key: &str) -> Option<i64> {
    let needle = format!("\"{key}\"");
    let at = json.find(&needle)? + needle.len();
    let rest = json[at..].trim_start().strip_prefix(':')?.trim_start();
    let digits: String = rest
        .chars()
        .take(21)
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    if digits.len() > 20 {
        return None;
    }
    digits.parse::<i64>().ok()
}

/// Whether `value` is finite (neither NaN nor infinite).
pub fn finite(value: f64) -> bool {
    value.is_finite()
}

/// `Some(value)` when `value` is finite, `None` otherwise: the
/// finite-or-None guard computed results pass through so an
/// overflow to infinity or NaN is refused, never returned.
pub fn finite_or_none(value: f64) -> Option<f64> {
    if value.is_finite() {
        Some(value)
    } else {
        None
    }
}

/// Whether every value in `values` is finite (vacuously true when empty).
pub fn all_finite(values: &[f64]) -> bool {
    values.iter().all(|v| v.is_finite())
}

/// Whether `value` is finite and inside `[lo, hi]`.
pub fn finite_in(value: f64, lo: f64, hi: f64) -> bool {
    value.is_finite() && value >= lo && value <= hi
}

/// Whether `value` is finite and inside `[f64::MIN_POSITIVE, hi]`.
pub fn positive(value: f64, hi: f64) -> bool {
    finite_in(value, f64::MIN_POSITIVE, hi)
}

/// Whether `value` is finite and inside `[0.0, hi]`.
pub fn nonnegative(value: f64, hi: f64) -> bool {
    finite_in(value, 0.0, hi)
}

/// Pad `buf` with zero bytes until its length is a multiple of `align`.
pub fn pad_align(buf: &mut Vec<u8>, align: usize) {
    while buf.len() % align != 0 {
        buf.push(0);
    }
}

/// `"on"` when `b` is true, `"off"` otherwise.
pub fn on_off(b: bool) -> &'static str {
    if b {
        "on"
    } else {
        "off"
    }
}

/// `"true"` when `b` is true, `"false"` otherwise.
pub fn bool_str(b: bool) -> &'static str {
    if b {
        "true"
    } else {
        "false"
    }
}

/// Owned `String` copies of `parts`, in order.
pub fn argv_strings(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

/// Fetch parameter `index`, substituting `default` for a
/// missing or empty slot.
pub fn param_or(params: &[Option<u32>], index: usize, default: u32) -> u32 {
    params.get(index).copied().flatten().unwrap_or(default)
}

/// Trimmed `id` when 1..=128 bytes with no control characters.
pub fn clean_id(id: &str) -> Option<String> {
    let id = id.trim();
    let ok = (1..=128).contains(&id.len()) && !id.chars().any(|c| c.is_control());
    ok.then(|| id.to_string())
}

/// Trimmed `label` when non-empty, at most `max` chars, with no
/// control characters.
pub fn clean_label(label: &str, max: usize) -> Option<String> {
    let label = label.trim();
    let ok =
        !label.is_empty() && label.chars().count() <= max && !label.chars().any(|c| c.is_control());
    ok.then(|| label.to_string())
}

/// Clamp finite `v` into `[lo, hi]`; non-finite values yield `fallback`.
pub fn finite_clamp(v: f32, lo: f32, hi: f32, fallback: f32) -> f32 {
    if v.is_finite() {
        v.clamp(lo, hi)
    } else {
        fallback
    }
}

/// Encode `s` as NUL-terminated UTF-16.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// First offset of `needle` in `haystack`, if present. An empty needle
/// panics, as in the copies this replaces (`windows(0)`).
pub fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Format `cents` as `<currency> <units>.<two-digit cents>`.
pub fn money(cents: u64, currency: &str) -> String {
    format!("{currency} {}.{:02}", cents / 100, cents % 100)
}

/// True for a canonical unsigned integer spelling: non-empty,
/// ASCII digits only, no leading zero unless the value is `0`.
pub fn plain_uint(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))
}

/// Reject a flag or field given more than once.
pub fn reject_duplicate(seen: bool, name: &str) -> Result<(), String> {
    if seen {
        Err(format!("{name} given more than once"))
    } else {
        Ok(())
    }
}

/// Split a packed ARGB pixel into its (alpha, red, green, blue) bytes.
pub fn argb_channels(color: u32) -> (u8, u8, u8, u8) {
    (
        (color >> 24) as u8,
        (color >> 16) as u8,
        (color >> 8) as u8,
        color as u8,
    )
}

/// True for a D-Bus object path of 2..=255 bytes: leading `/`, no
/// trailing `/`, and every element non-empty ASCII alphanumeric/`_`.
/// The root path `/` itself is excluded.
pub fn valid_object_path(path: &str) -> bool {
    path.len() > 1
        && path.len() <= 255
        && path.starts_with('/')
        && !path.ends_with('/')
        && path[1..]
            .split('/')
            .all(|el| !el.is_empty() && el.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'))
}

/// True for a word character: alphanumeric (Unicode) or `_`.
pub fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Clamp `offset` into `text` and back to a char boundary.
pub fn clamp_boundary(text: &str, offset: usize) -> usize {
    let mut at = offset.min(text.len());
    while at > 0 && !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// Longest prefix of `s` within `max` bytes, on a char boundary.
pub fn truncate_bytes(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Owned form of [`truncate_bytes`], spelled as the verbatim
/// copies several callers already use.
pub fn truncate_bytes_string(s: &str, cap: usize) -> String {
    if s.len() <= cap {
        return s.to_string();
    }
    let mut end = cap;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Write an offset-bearing error message: the message alone
/// when `offset` is `usize::MAX` (not position-bound),
/// otherwise the message with its byte offset appended.
/// Verbatim body shared by the editor leap17-21 error types.
pub fn write_offset_error(
    f: &mut std::fmt::Formatter<'_>,
    message: &str,
    offset: usize,
) -> std::fmt::Result {
    if offset == usize::MAX {
        write!(f, "{}", message)
    } else {
        write!(f, "{} (at byte {})", message, offset)
    }
}

/// Join lines without exceeding `max_bytes`; whole lines are
/// dropped rather than cut mid-line, and joining stops at the
/// first line that would exceed the bound.
pub fn bounded_join(lines: Vec<String>, max_bytes: usize) -> String {
    let mut out = String::new();
    for line in lines {
        let extra = if out.is_empty() {
            line.len()
        } else {
            line.len() + 1
        };
        if out.len() + extra > max_bytes {
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        all_finite, argb_channels, argv_strings, bool_str, bounded_field, bounded_join,
        canonical_i32_option, canonical_i64_option, canonical_u32_option,
        canonical_u64_len20_option, canonical_u64_option, canonical_usize_option, clamp_boundary,
        clean_id, clean_label, clean_line, credential_shaped, escape_colon_equals_field,
        escape_field, escape_field_replace_chain, escape_percent_field, escape_pipe_comma_field,
        escape_pipe_field, escaped_field_len, find_bytes, finite, finite_clamp, finite_in,
        finite_or_none, fold_line, hex_encode, hex_val, html_escape, html_escape_into,
        is_format_char, is_sha256_hex, is_word_char, json_escape, json_number, json_quote,
        json_string, last_line_or_no_output, money, nonnegative, on_off, one_of_field, pad_align,
        param_or, parse_bool, parse_bool_loose, parse_canonical_u64_field,
        parse_trimmed_canonical_i64_field, parse_trimmed_canonical_u64_field, parse_u64_field,
        percent_decode_lossy, percent_decode_plus_lossy, percent_decode_plus_signed_lossy,
        percent_decode_signed_lossy, percent_encode_attr, plain_uint, positive, reject_duplicate,
        skip_ws, truncate_bytes, truncate_bytes_string, unescape_field, unhex, url_encode,
        utf8_args, utf8_len, valid_object_path, valid_record_text, valid_record_text_short,
        valid_store_text, valid_store_text_short, wide, write_json_string,
        write_json_string_with_bf, write_offset_error, xml_escape, xml_escape_with_apos,
        yes_no_field,
    };

    #[test]
    fn round_trips_structural_characters() {
        for raw in ["plain", "a\tb", "a\nb", "a\rb", "a\\b", "\\t\\n", ""] {
            assert_eq!(unescape_field(&escape_field(raw)).unwrap(), raw);
        }
        assert_eq!(escape_field("a\tb\nc"), "a\\tb\\nc");
    }

    #[test]
    fn escape_field_replace_chain_matches_escape_field() {
        for raw in ["plain", "a\tb", "a\nb", "a\rb", "a\\b", "\\t\\n", ""] {
            assert_eq!(escape_field_replace_chain(raw), escape_field(raw));
            assert_eq!(
                unescape_field(&escape_field_replace_chain(raw)).unwrap(),
                raw
            );
        }
        assert_eq!(escape_field_replace_chain("a\tb\nc"), "a\\tb\\nc");
        for raw in ["plain", "a\tb", "a\nb", "a\rb", "a\\b", "\\t\\n", ""] {
            assert_eq!(escaped_field_len(raw), escape_field(raw).len());
        }
    }

    #[test]
    fn json_quote_and_write_json_string_escape() {
        for raw in ["plain", "a\"b", "a\\b", "a\nb\rc\td", "\u{1}\u{1f}", ""] {
            let mut out = String::from("x=");
            write_json_string(&mut out, raw);
            assert_eq!(out, format!("x={}", json_quote(raw)));
            assert_eq!(json_quote(raw), format!("\"{}\"", json_escape(raw)));
        }
        assert_eq!(json_quote(""), "\"\"");
        assert_eq!(json_quote("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
        assert_eq!(json_quote("\u{1}"), "\"\\u0001\"");
        // DEL and non-ASCII pass through unescaped.
        assert_eq!(json_quote("\u{7f}é"), "\"\u{7f}é\"");
        let mut bf = String::new();
        write_json_string_with_bf(&mut bf, "a\u{8}b\u{c}c\u{1}");
        assert_eq!(bf, "\"a\\bb\\fc\\u0001\"");
    }

    #[test]
    fn url_encode_percent_encodes_reserved_bytes() {
        assert_eq!(url_encode(""), "");
        assert_eq!(url_encode("Az09-_.~"), "Az09-_.~");
        assert_eq!(url_encode("a b+c/d%e=f&g"), "a%20b%2Bc%2Fd%25e%3Df%26g");
        assert_eq!(url_encode("\u{0}\n"), "%00%0A");
        // Non-ASCII encodes per UTF-8 byte, uppercase hex.
        assert_eq!(url_encode("é"), "%C3%A9");
    }

    #[test]
    fn escape_pipe_field_structural_characters() {
        assert_eq!(escape_pipe_field("plain"), "plain");
        assert_eq!(escape_pipe_field("a|b"), "a%7Cb");
        assert_eq!(escape_pipe_field("100%"), "100%25");
        assert_eq!(escape_pipe_field("a\nb\rc"), "a%0Ab%0Dc");
        // Percent first: a literal escape spelling stays literal.
        assert_eq!(escape_pipe_field("%7C"), "%257C");
        // Comma and tab are not structural in this format.
        assert_eq!(escape_pipe_field("a,b\tc"), "a,b\tc");
        assert_eq!(escape_pipe_field(""), "");
    }

    #[test]
    fn escape_pipe_comma_field_structural_characters() {
        assert_eq!(escape_pipe_comma_field("plain"), "plain");
        assert_eq!(escape_pipe_comma_field("a|b,c"), "a%7Cb%2Cc");
        assert_eq!(escape_pipe_comma_field("100%"), "100%25");
        assert_eq!(escape_pipe_comma_field("a\nb\rc"), "a%0Ab%0Dc");
        // Percent first: a literal escape spelling stays literal.
        assert_eq!(escape_pipe_comma_field("%2C"), "%252C");
        // Tab is not structural in this format.
        assert_eq!(escape_pipe_comma_field("a\tb"), "a\tb");
        assert_eq!(escape_pipe_comma_field(""), "");
    }

    #[test]
    fn hex_encode_lowercase() {
        assert_eq!(hex_encode(&[]), "");
        assert_eq!(hex_encode(&[0x00, 0xab, 0xff]), "00abff");
    }

    #[test]
    fn unhex_decodes_pairs() {
        assert_eq!(unhex(""), Vec::<u8>::new());
        assert_eq!(unhex("00abFF"), vec![0x00, 0xab, 0xff]);
    }

    #[test]
    fn parse_bool_strict() {
        assert_eq!(parse_bool("true"), Some(true));
        assert_eq!(parse_bool("false"), Some(false));
        assert_eq!(parse_bool("True"), None);
        assert_eq!(parse_bool("1"), None);
        assert_eq!(parse_bool(""), None);
    }

    #[test]
    fn parse_u64_field_loose_spelling() {
        assert_eq!(parse_u64_field("7", "count"), Ok(7));
        assert_eq!(parse_u64_field(" 7 ", "count"), Ok(7));
        assert_eq!(parse_u64_field("+7", "count"), Ok(7));
        assert_eq!(parse_u64_field("007", "count"), Ok(7));
        // Error quotes the original, untrimmed text.
        assert_eq!(
            parse_u64_field(" x ", "count"),
            Err("count wants a number, got \" x \"".to_string())
        );
        assert!(parse_u64_field("", "count").is_err());
        assert!(parse_u64_field("-1", "count").is_err());
        assert!(parse_u64_field("18446744073709551616", "count").is_err());
    }

    #[test]
    fn parse_trimmed_canonical_u64_field_canonical_digits() {
        assert_eq!(parse_trimmed_canonical_u64_field("7", "count"), Ok(7));
        assert_eq!(parse_trimmed_canonical_u64_field(" 7 ", "count"), Ok(7));
        assert_eq!(parse_trimmed_canonical_u64_field("0", "count"), Ok(0));
        // Error quotes the trimmed text.
        assert_eq!(
            parse_trimmed_canonical_u64_field(" +7 ", "count"),
            Err("count wants a number, got \"+7\"".to_string())
        );
        assert!(parse_trimmed_canonical_u64_field("007", "count").is_err());
        assert!(parse_trimmed_canonical_u64_field("", "count").is_err());
        assert!(parse_trimmed_canonical_u64_field("18446744073709551616", "count").is_err());
    }

    #[test]
    fn parse_trimmed_canonical_i64_field_canonical_digits() {
        assert_eq!(parse_trimmed_canonical_i64_field("7", "count"), Ok(7));
        assert_eq!(parse_trimmed_canonical_i64_field(" -7 ", "count"), Ok(-7));
        assert_eq!(parse_trimmed_canonical_i64_field("0", "count"), Ok(0));
        // Error quotes the trimmed text.
        assert_eq!(
            parse_trimmed_canonical_i64_field(" -0 ", "count"),
            Err("count wants a whole number, got \"-0\"".to_string())
        );
        assert!(parse_trimmed_canonical_i64_field("+7", "count").is_err());
        assert!(parse_trimmed_canonical_i64_field("007", "count").is_err());
        assert!(parse_trimmed_canonical_i64_field("-007", "count").is_err());
        assert!(parse_trimmed_canonical_i64_field("-", "count").is_err());
        assert!(parse_trimmed_canonical_i64_field("", "count").is_err());
        assert!(parse_trimmed_canonical_i64_field("9223372036854775808", "count").is_err());
    }

    #[test]
    fn parse_canonical_u64_field_exact_spelling() {
        assert_eq!(parse_canonical_u64_field("7", "count"), Ok(7));
        assert_eq!(parse_canonical_u64_field("0", "count"), Ok(0));
        assert_eq!(
            parse_canonical_u64_field(" 7", "count"),
            Err("count wants a canonical number, got \" 7\"".to_string())
        );
        assert!(parse_canonical_u64_field("+7", "count").is_err());
        assert!(parse_canonical_u64_field("007", "count").is_err());
        assert!(parse_canonical_u64_field("", "count").is_err());
        assert!(parse_canonical_u64_field("18446744073709551616", "count").is_err());
    }

    #[test]
    fn canonical_option_exact_spelling() {
        assert_eq!(canonical_i64_option("0"), Some(0));
        assert_eq!(canonical_i64_option("-7"), Some(-7));
        assert_eq!(canonical_i64_option("-9223372036854775808"), Some(i64::MIN));
        for bad in [
            "",
            "-",
            "-0",
            "007",
            "-007",
            "+7",
            " 7",
            "7 ",
            "9223372036854775808",
        ] {
            assert_eq!(canonical_i64_option(bad), None, "{bad:?}");
        }
        assert_eq!(canonical_i32_option("-2147483648"), Some(i32::MIN));
        assert_eq!(canonical_i32_option("2147483648"), None);
        assert_eq!(canonical_i32_option("-0"), None);
        assert_eq!(canonical_u64_option("18446744073709551615"), Some(u64::MAX));
        for bad in ["", "-1", "+1", "001", " 1", "18446744073709551616"] {
            assert_eq!(canonical_u64_option(bad), None, "{bad:?}");
        }
        assert_eq!(canonical_u32_option("4294967295"), Some(u32::MAX));
        assert_eq!(canonical_u32_option("4294967296"), None);
        assert_eq!(canonical_usize_option("7"), Some(7));
        assert_eq!(canonical_usize_option("007"), None);
        assert_eq!(canonical_usize_option("-1"), None);
        // The len20 variant keeps its length guard on top of
        // the same canonical spelling rules.
        assert_eq!(
            canonical_u64_len20_option("18446744073709551615"),
            Some(u64::MAX)
        );
        assert_eq!(canonical_u64_len20_option("100000000000000000000"), None);
        assert_eq!(canonical_u64_len20_option("007"), None);
    }

    #[test]
    fn one_of_and_bounded_field_errors() {
        assert_eq!(one_of_field("yes", &["yes", "no"], "flag"), Ok(()));
        assert_eq!(
            one_of_field("maybe", &["yes", "no"], "flag"),
            Err("flag \"maybe\" wants one of yes|no; refusing".to_string())
        );
        assert_eq!(bounded_field(5, 5, "count"), Ok(()));
        assert_eq!(
            bounded_field(6, 5, "count"),
            Err("count 6 over 5; refusing".to_string())
        );
    }

    #[test]
    fn yes_no_field_exact_spelling() {
        assert_eq!(yes_no_field("yes", "flag"), Ok(true));
        assert_eq!(yes_no_field("no", "flag"), Ok(false));
        assert_eq!(
            yes_no_field("maybe", "flag"),
            Err("flag \"maybe\" wants yes|no; refusing".to_string())
        );
        assert!(yes_no_field("Yes", "flag").is_err());
        assert!(yes_no_field(" yes", "flag").is_err());
        assert!(yes_no_field("", "flag").is_err());
    }

    #[test]
    fn is_format_char_canonical_set() {
        for c in [
            '\u{00ad}',
            '\u{200b}',
            '\u{202e}',
            '\u{2060}',
            '\u{feff}',
            '\u{fffe}',
            '\u{1fffe}',
            '\u{e0001}',
        ] {
            assert!(is_format_char(c), "{c:?}");
        }
        for c in ['a', ' ', '\u{00a0}', '\u{200a}', '\u{2027}'] {
            assert!(!is_format_char(c), "{c:?}");
        }
        assert!(is_format_char('\u{2065}'));
        assert!(is_format_char('\u{fe0f}'));
    }

    #[test]
    fn valid_record_text_canonical_guard() {
        assert_eq!(valid_record_text("plain label", "label", 32), Ok(()));
        assert_eq!(
            valid_record_text(" padded", "label", 32),
            Err("label is empty or padded".to_string())
        );
        assert_eq!(
            valid_record_text("", "label", 32),
            Err("label is empty or padded".to_string())
        );
        assert_eq!(
            valid_record_text("toolong", "label", 3),
            Err("label over 3 chars; refusing".to_string())
        );
        for bad in ["a|b", "a;b", "a\tb", "a\u{200b}b", "a\u{fffe}b"] {
            assert_eq!(
                valid_record_text(bad, "label", 32),
                Err("label holds control or format characters".to_string()),
                "{bad:?}"
            );
        }
        for bad in [
            "password = x",
            "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff1d}x",
            "Bearer abc",
        ] {
            assert_eq!(
                valid_record_text(bad, "label", 64),
                Err(
                    "label carries credential-shaped material; refusing to store secrets"
                        .to_string()
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            valid_record_text("https://user@host/path", "label", 64),
            Err("label carries URL credentials; refusing to store secrets".to_string())
        );
        assert_eq!(
            valid_record_text("//user%40host/path", "label", 64),
            Err("label carries URL credentials; refusing to store secrets".to_string())
        );
    }

    #[test]
    fn valid_record_text_short_separator_guard() {
        assert_eq!(valid_record_text_short("plain label", "label", 32), Ok(()));
        assert_eq!(
            valid_record_text_short(" padded", "label", 32),
            Err("label is empty or padded".to_string())
        );
        assert_eq!(
            valid_record_text_short("toolong", "label", 3),
            Err("label over 3 chars; refusing".to_string())
        );
        for bad in ["a|b", "a;b", "a\tb", "a\u{200b}b", "a\u{fffe}b"] {
            assert_eq!(
                valid_record_text_short(bad, "label", 32),
                Err("label holds control or separator characters".to_string()),
                "{bad:?}"
            );
        }
        for bad in [
            "password = x",
            "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}\u{ff1d}x",
            "Bearer abc",
        ] {
            assert_eq!(
                valid_record_text_short(bad, "label", 64),
                Err(
                    "label carries credential-shaped material; refusing to store secrets"
                        .to_string()
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            valid_record_text_short("https://user@host/path", "label", 64),
            Err("label carries URL credentials; refusing".to_string())
        );
        assert_eq!(
            valid_record_text_short("//user%40host/path", "label", 64),
            Err("label carries URL credentials; refusing".to_string())
        );
    }

    #[test]
    fn valid_store_text_separator_guard() {
        assert_eq!(valid_store_text("plain label", "label", 32), Ok(()));
        assert_eq!(
            valid_store_text(" padded", "label", 32),
            Err("label is empty or padded".to_string())
        );
        assert_eq!(
            valid_store_text("toolong", "label", 3),
            Err("label over 3 chars; refusing".to_string())
        );
        for bad in ["a|b", "a;b", "a\tb", "a\u{200b}b", "a\u{fffe}b"] {
            assert_eq!(
                valid_store_text(bad, "label", 32),
                Err("label holds control or separator characters".to_string()),
                "{bad:?}"
            );
        }
        for bad in ["password=x", "Bearer abc", "a private key"] {
            assert_eq!(
                valid_store_text(bad, "label", 64),
                Err(
                    "label carries credential-shaped material; refusing to store secrets"
                        .to_string()
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            valid_store_text("https://user@host/path", "label", 64),
            Err("label carries URL credentials; refusing to store secrets".to_string())
        );
        assert_eq!(valid_store_text("https://host/path", "label", 64), Ok(()));
    }

    #[test]
    fn valid_store_text_short_separator_guard() {
        assert_eq!(valid_store_text_short("plain label", "label", 32), Ok(()));
        assert_eq!(
            valid_store_text_short(" padded", "label", 32),
            Err("label is empty or padded".to_string())
        );
        assert_eq!(
            valid_store_text_short("toolong", "label", 3),
            Err("label over 3 chars; refusing".to_string())
        );
        for bad in ["a|b", "a;b", "a\tb", "a\u{200b}b", "a\u{fffe}b"] {
            assert_eq!(
                valid_store_text_short(bad, "label", 32),
                Err("label holds control or separator characters".to_string()),
                "{bad:?}"
            );
        }
        // Marker-naming refusal, five markers only.
        assert_eq!(
            valid_store_text_short("Token=x", "label", 64),
            Err("label carries token= material; refusing to store secrets".to_string())
        );
        assert_eq!(
            valid_store_text_short("a private key", "label", 64),
            Err("label carries private key material; refusing to store secrets".to_string())
        );
        // The shared credential judgement is layered here too:
        // URL userinfo and a bearer value refuse even though
        // the five-marker scan alone would pass them (the
        // earlier sink divergence is closed).
        assert_eq!(
            valid_store_text_short("https://user@host/path", "label", 64),
            Err("label carries credential-shaped material; refusing to store secrets".to_string())
        );
        assert_eq!(
            valid_store_text_short("Bearer abc", "label", 64),
            Err("label carries credential-shaped material; refusing to store secrets".to_string())
        );
        // A redaction placeholder is not a credential value.
        assert_eq!(
            valid_store_text_short("Bearer <redacted>", "label", 64),
            Ok(())
        );
    }

    #[test]
    fn credential_shaped_generative_categories_refuse() {
        for bad in [
            // Stem + assignment, every separator spelling.
            "password: hunter2",
            "Passwd = hunter2",
            "pwd=hunter2",
            "api-key: abc",
            "api key = abc",
            "APIKEY=abc",
            "x-api-key: abc",
            "access token: abc",
            "refresh-token=abc",
            "client secret: abc",
            "db_password=hunter2",
            "\"password\": \"hunter2\"",
            "session_key: abc",
            "seed phrase: word word word",
            "cookie: session=abc",
            "cookie: x",
            "Authorization: Bearer abc123def456",
            // Generative stem tails: glued, plural, compound,
            // digit-tailed.
            "secretkey=abc",
            "secret-key=abc",
            "secret keys: abc",
            "token-value=abc",
            "token value: abc",
            "credentials=abc",
            "cookies=abc",
            "password123=abc",
            "passwd123=abc",
            "passwords: abc",
            "mysecretkey=abc",
            "passcode: 1234",
            "--token abc",
            "--api-key abc",
            // Encoded assignments: percent, double percent,
            // HTML entity, percent-encoded control separators.
            "token%3Dabc",
            "token%3Aabc",
            "token%3Dx",
            "password%253dabc",
            "password&#61;abc",
            "password&#x3d;abc",
            "password&equals;abc",
            "password&#61abc",
            "token%09=abc",
            "token%0a=abc",
            "pass%77ord=abc",
            // Fullwidth, format characters (including U+2060
            // and variation selectors), combining marks,
            // confusable stems, leet stems.
            "\u{ff54}\u{ff4f}\u{ff4b}\u{ff45}\u{ff4e}\u{ff1d}abc",
            "pass\u{200b}word=hunter2",
            "pass\u{2060}word=hunter2",
            "pass\u{fe0f}word=hunter2",
            "pass\u{0301}word=hunter2",
            "p\u{0430}ssword=hunter2",
            "t\u{03bf}ken=abc",
            "p4ssword=hunter2",
            "t0ken=abc",
            "p@ssword=hunter2",
            // Scheme values at any length or shape: short,
            // digit-free letter runs, short base64.
            "bearer abc",
            "bearer abcdefghijkl",
            "bearer abc123def456",
            "basic abc",
            "basic dXNlcg==",
            "basic abc123",
            "bearer: abc",
            "bearer=abc",
            // PEM headers.
            "-----BEGIN RSA PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----",
            "BEGIN EC PRIVATE KEY",
            "begin private key",
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            // URL userinfo: scheme, protocol-relative,
            // backslash authority, bare user:pass@host.
            "https://user:pass@example.com/x",
            "//user:pass@example.com/x",
            "//user@example.com/x",
            "https:\\\\user:pass@example.com/x",
            "\\\\user:pass@example.com",
            "user:pass@example.com",
            "see user:pass@example.com here",
            // Identity/session stems are credential-pair
            // halves and judge like the secret stems.
            "auth=abc",
            "session=abc",
            "login=abc",
            "username=abc",
            "user=abc",
            "pass=abc",
            "--auth abc",
            "--session abc",
            // Arbitrary glued compound tails refuse by
            // category; plural/digit/suffix material in any
            // combination or order judges the same.
            "secretbanana=abc",
            "tokenbanana=abc",
            "passwordbanana=abc",
            "secret-banana=abc",
            "secret_banana=abc",
            "cookies2=abc",
            "credentials123=abc",
            "passwords123=abc",
            "tokens123=abc",
            "apikeys123=abc",
            "password123s=abc",
            "secret keys123: abc",
            "cookies 2 = abc",
            // Every punctuation separator carrying a value
            // is an assignment spelling.
            "password->abc",
            "password|abc",
            "password;abc",
            "password/abc",
            "password\\abc",
            "password#abc",
            "password?abc",
            "password&abc",
            "password+abc",
            "password~abc",
            "password*abc",
            "password@abc",
            "password^abc",
            "password!abc",
            "password$abc",
            "password(abc)",
            "password[abc]",
            "password<abc>",
            "password | abc",
            "password -> abc",
            // Fullwidth encoding alphabets and unterminated
            // named entities decode like their ASCII twins.
            "token\u{ff05}3dabc",
            "token\u{ff05}\u{ff13}\u{ff44}abc",
            "password\u{ff06}equals;abc",
            "password\u{ff06}\u{ff45}\u{ff51}\u{ff55}\u{ff41}\u{ff4c}\u{ff53}\u{ff1b}abc",
            "password&equalsabc",
            "password&colonabc",
            // Scheme glued to a non-word tail refuses.
            "bearerabc123",
            "bearer123",
            "basic123",
            // PEM headers with ordinary terminators, glued
            // segments, and key material after the header.
            "begin private key.",
            "begin private key,",
            "begin private key;",
            "begin privatekey",
            "begin privatekey.",
            "beginprivatekey",
            "begin rsa privatekey-----",
            "begin private keys.",
            "begin private key MIIEvQIBADANBg",
            // Bare userinfo with any host: single label,
            // localhost, IP literal, scheme-prefixed.
            "user:pass@host",
            "user:pass@localhost",
            "user:pass@127.0.0.1",
            "user:pass@[::1]",
            "https:user:pass@host",
            "//user@host",
            // Unicode punctuation separators carry a value
            // like their ASCII twins, whatever block spells
            // them; the unterminated hex entity spelling a
            // separator byte judges like the decimal twin.
            "password\u{2014}abc",
            "password\u{b7}abc",
            "password\u{2022}abc",
            "password\u{2026}abc",
            "password\u{ab}abc",
            "password\u{a7}abc",
            "password\u{2236}abc",
            "password\u{fe55}abc",
            "password\u{203d}abc",
            "password\u{205a}abc",
            "password\u{3001}abc",
            "password&#x3dabc",
            "password&#x3aabc",
            "token&#x2fabc",
            // The wider credential stem vocabulary refuses
            // with an assignment, glued and digit-tailed
            // forms included, like otp/cvv/auth/session.
            "pin=abc",
            "mfa=abc",
            "2fa=abc",
            "seed=abc",
            "recovery=abc",
            "backup=abc",
            "wallet=abc",
            "cert=abc",
            "hash=abc",
            "salt=abc",
            "ssh=abc",
            "gpg=abc",
            "private=abc",
            "keypair=abc",
            "keystore=abc",
            "verification=abc",
            "walletseed=abc",
            "mypin=abc",
            "pin123=abc",
            "seed123=abc",
            "--pin abc",
            "--seed abc",
            "backup_key=abc",
            "hash_value=abc",
            "private_key=abc",
            "recovery_code=abc",
            "verification_code=abc",
            "pin_code=abc",
        ] {
            assert!(credential_shaped(bad), "{bad:?} must refuse");
        }
    }

    #[test]
    fn credential_shaped_benign_neighbours_stand() {
        for ok in [
            "password policy",
            "password policy: strict",
            "token count",
            "token count: 5",
            "secretary: Jane",
            "tokenizer: fast",
            "api key management",
            "api key management: team",
            "cookie recipe",
            "cookie recipe: chips",
            "bearer bonds",
            "bearer <redacted>",
            "basic training",
            "basic training123456",
            "basically fine",
            "https://example.com/path@version",
            "private key management policy",
            "begin private key management",
            "beginner private key notes",
            "recovery key ceremony notes",
            "notes // see @home",
            "a//b@c",
            "mailto:team@example.invalid",
            "shared/@budget-2026.xlsx",
            "Quarterly report",
            "--token",
            "passwordless: enabled",
            "credentialed: yes",
            // Ordinary derived words stand by morphology.
            "author: Jane",
            "authority: local",
            "authentication: enabled",
            "passage: north",
            "passenger: list",
            "useful: yes",
            "user-friendly: yes",
            "tokenizers: fast",
            // Scheme words with ordinary words: long
            // pronounceable words, digit tails for either
            // scheme, glued ordinary tails, capitalised.
            "bearer tokenization",
            "bearer bonds123456",
            "bearerbonds",
            "bearertokenization",
            "Basic Training",
            "bearer Bonds",
            // Sentence punctuation, possessives, quoted and
            // parenthesised words, placeholders, paths, and
            // email addresses stand.
            "password. Policy follows",
            "password, policy",
            "password?",
            "password's policy",
            "\"password\" policy",
            "password (policy)",
            "<password> placeholder",
            "/home/user/Documents",
            "https://example.com/token/abc",
            "user@example.com",
            "token-count",
            "token_count",
            // Derived words and ordinary phrases of the
            // wider stem vocabulary stand.
            "hashing: fast",
            "salted: yes",
            "certified: yes",
            "certificate: framed",
            "backup policy: nightly",
            "recovery ceremony notes",
            "private key management",
            "seedling: planted",
            "CRABBY_BACKUP_HOOK_ID=show",
            "CRABBY_BACKUP_HOOK_PHASE=pre",
            "hashbrown=abc",
            "backup_hook_id=show",
        ] {
            assert!(!credential_shaped(ok), "{ok:?} must stand");
        }
    }

    #[test]
    fn credential_shaped_boundaries_are_explicit() {
        // Deliberate boundaries, pinned rather than silent:
        // decoding stops at three layers, but a deeper
        // percent-encoded assignment still refuses because
        // the percent itself is an assignment separator
        // carrying a value; a natural
        // language disclosure with no assignment punctuation
        // stands (shape judgement, not content judgement);
        // and a scheme-like word before a colon is judged
        // as user:pass@host unless it is a known
        // non-credential URI scheme (fail-closed conflict:
        // `note:bob@host` reads as credentials).
        assert!(credential_shaped("password%2525253dabc"));
        assert!(!credential_shaped("password%20policy"));
        assert!(!credential_shaped("the password is hunter2"));
        assert!(credential_shaped("note:bob@example.com"));
        // Fail-closed conflicts, pinned rather than silent:
        // a glued slug phrase judges as a compound key
        // (the space-separated phrase stands above), prose
        // punctuation carrying a word judges as an
        // assignment, an unterminated-entity lookalike
        // decodes, and a plural of the short stem `pass`
        // judges as a credential tail.
        assert!(credential_shaped("token_count: 5"));
        assert!(credential_shaped("token-count: 5"));
        assert!(credential_shaped("cookie-recipe: chips"));
        assert!(credential_shaped("password; policy follows"));
        assert!(credential_shaped("token + count"));
        assert!(credential_shaped("token&colonial history"));
        assert!(credential_shaped("passes: 2"));
        // Ordinary compounds of a short stem and ordinary
        // labels of the wider stem vocabulary refuse
        // fail-closed, pinned and flagged rather than
        // silent; their derived-word and phrase neighbours
        // stand in the benign list.
        assert!(credential_shaped("passport: x"));
        assert!(credential_shaped("passbook: x"));
        assert!(credential_shaped("cookiecutter: x"));
        assert!(credential_shaped("userland: x"));
        assert!(credential_shaped("passerby: x"));
        assert!(credential_shaped("backup: nightly"));
        assert!(credential_shaped("hash: browns"));
        assert!(credential_shaped("salt: 1 tsp"));
        assert!(credential_shaped("private: yes"));
        assert!(credential_shaped("recovery: mode"));
        assert!(credential_shaped("verification: enabled"));
        // Word-shape boundary in the other direction: a
        // scheme value that is an ordinary word with a
        // digit tail stands as a word for either scheme.
        assert!(!credential_shaped("bearer token123456"));
        // A scheme value shorter than an ordinary word
        // refuses even when it is a short English word.
        assert!(credential_shaped("bearer of news"));
        // A space-separated phrase tail that is not
        // compound-suffix material stands as a phrase,
        // however odd the noun; the glued twin refuses.
        assert!(!credential_shaped("secret banana = abc"));
        // Hostile floods stay bounded and linear: decoding
        // never expands, and a giant repeated stem is
        // checked at its ends only.
        assert!(!credential_shaped(&"%25".repeat(100_000)));
        assert!(!credential_shaped(&"&#61;".repeat(50_000)));
        assert!(credential_shaped(&format!(
            "{}=x",
            "password".repeat(1_000)
        )));
    }

    #[test]
    fn credential_guards_share_one_judgement() {
        // Every foundation guard refuses the same generative
        // spellings, so record-model sinks cannot diverge.
        for bad in [
            "api key = x",
            "cookie: x",
            "token%3Dx",
            "secretkey=x",
            "secretbanana=x",
            "cookies2=x",
            "auth=x",
            "password|x",
            "user:pass@host",
        ] {
            assert!(valid_record_text(bad, "label", 64).is_err(), "{bad}");
            assert!(valid_record_text_short(bad, "label", 64).is_err(), "{bad}");
            assert!(valid_store_text(bad, "label", 64).is_err(), "{bad}");
            assert!(valid_store_text_short(bad, "label", 64).is_err(), "{bad}");
        }
        for ok in ["plain label", "token count", "basic training"] {
            assert_eq!(valid_record_text(ok, "label", 64), Ok(()), "{ok}");
            assert_eq!(valid_record_text_short(ok, "label", 64), Ok(()), "{ok}");
            assert_eq!(valid_store_text(ok, "label", 64), Ok(()), "{ok}");
            assert_eq!(valid_store_text_short(ok, "label", 64), Ok(()), "{ok}");
        }
    }

    #[test]
    fn fold_line_folds_at_75_octets_utf8_safe() {
        let mut out = String::new();
        fold_line("short", &mut out);
        assert_eq!(out, "short\r\n");
        let exact = "a".repeat(75);
        out.clear();
        fold_line(&exact, &mut out);
        assert_eq!(out, format!("{exact}\r\n"));
        let long = "a".repeat(76);
        out.clear();
        fold_line(&long, &mut out);
        assert_eq!(out, format!("{}\r\n a\r\n", "a".repeat(75)));
        // Multi-byte char straddling the budget moves whole to the
        // continuation line.
        let wide = format!("{}\u{e9}", "a".repeat(74));
        out.clear();
        fold_line(&wide, &mut out);
        assert_eq!(out, format!("{}\r\n \u{e9}\r\n", "a".repeat(74)));
    }

    #[test]
    fn unknown_escape_is_refused() {
        assert!(unescape_field("bad \\q").is_err());
        assert!(unescape_field("trailing \\").is_err());
    }

    #[test]
    fn utf8_len_leading_byte_classes() {
        assert_eq!(utf8_len(0x00), 1);
        assert_eq!(utf8_len(0x7f), 1);
        assert_eq!(utf8_len(0xc2), 2);
        assert_eq!(utf8_len(0xdf), 2);
        assert_eq!(utf8_len(0xe0), 3);
        assert_eq!(utf8_len(0xef), 3);
        assert_eq!(utf8_len(0xf0), 4);
        assert_eq!(utf8_len(0xff), 4);
        // Continuation/invalid leads fall through to 4, as in the copies.
        assert_eq!(utf8_len(0x80), 4);
    }

    #[test]
    fn clean_line_strips_controls_caps_and_trims() {
        assert_eq!(clean_line("  a\tb\nc\u{7}  ", 64), "abc");
        assert_eq!(clean_line("abcdef", 3), "abc");
        // Cap counts chars after control filtering, before trim.
        assert_eq!(clean_line("  ab", 3), "a");
        assert_eq!(clean_line("", 64), "");
        assert_eq!(clean_line("abc", 0), "");
    }

    #[test]
    fn skip_ws_advances_past_json_whitespace_only() {
        assert_eq!(skip_ws(b" \t\n\rx", 0), 4);
        assert_eq!(skip_ws(b"ab", 0), 0);
        assert_eq!(skip_ws(b"a  b", 1), 3);
        assert_eq!(skip_ws(b"   ", 0), 3);
        assert_eq!(skip_ws(b"", 0), 0);
        // Other control bytes are not whitespace here.
        assert_eq!(skip_ws(b"\x0b\x0c x", 0), 0);
    }

    #[test]
    fn finite_in_pins_bounds_and_rejects_non_finite() {
        assert!(finite_in(0.0, 0.0, 1.0));
        assert!(finite_in(1.0, 0.0, 1.0));
        assert!(finite_in(0.5, 0.0, 1.0));
        assert!(!finite_in(-0.5, 0.0, 1.0));
        assert!(!finite_in(1.5, 0.0, 1.0));
        assert!(!finite_in(f64::NAN, 0.0, 1.0));
        assert!(!finite_in(f64::INFINITY, 0.0, 1.0));
        assert!(!finite_in(f64::NEG_INFINITY, 0.0, 1.0));
        // Empty range admits nothing, as in the copies this replaces.
        assert!(!finite_in(0.5, 1.0, 0.0));
    }

    #[test]
    fn positive_and_nonnegative_pin_lower_bounds() {
        assert!(positive(f64::MIN_POSITIVE, 1.0));
        assert!(positive(1.0, 1.0));
        // Subnormals below MIN_POSITIVE are rejected, as in the copies.
        assert!(!positive(f64::MIN_POSITIVE / 2.0, 1.0));
        assert!(!positive(0.0, 1.0));
        assert!(!positive(-0.0, 1.0));
        assert!(!positive(1.5, 1.0));
        assert!(!positive(f64::NAN, 1.0));
        assert!(!positive(f64::INFINITY, 1.0));
        assert!(nonnegative(0.0, 1.0));
        assert!(nonnegative(-0.0, 1.0));
        assert!(nonnegative(f64::MIN_POSITIVE / 2.0, 1.0));
        assert!(nonnegative(1.0, 1.0));
        assert!(!nonnegative(-0.5, 1.0));
        assert!(!nonnegative(1.5, 1.0));
        assert!(!nonnegative(f64::NAN, 1.0));
        assert!(!nonnegative(f64::INFINITY, 1.0));
    }

    #[test]
    fn finite_or_none_passes_finite_and_refuses_non_finite() {
        assert_eq!(finite_or_none(0.0), Some(0.0));
        assert_eq!(finite_or_none(-0.0), Some(-0.0));
        assert_eq!(
            finite_or_none(f64::MIN_POSITIVE / 2.0),
            Some(f64::MIN_POSITIVE / 2.0)
        );
        assert_eq!(finite_or_none(f64::MAX), Some(f64::MAX));
        assert_eq!(finite_or_none(f64::NAN), None);
        assert_eq!(finite_or_none(f64::INFINITY), None);
        assert_eq!(finite_or_none(f64::NEG_INFINITY), None);
    }

    #[test]
    fn parse_bool_loose_and_finite_pin_copies() {
        for s in ["true", "yes", "on", "1", " TRUE ", "Yes", "ON"] {
            assert_eq!(parse_bool_loose(s), Some(true), "{s:?}");
        }
        for s in ["false", "no", "off", "0", " FALSE ", "No", "OFF"] {
            assert_eq!(parse_bool_loose(s), Some(false), "{s:?}");
        }
        for s in ["", "2", "y", "enabled", "true false"] {
            assert_eq!(parse_bool_loose(s), None, "{s:?}");
        }
        assert!(finite(0.0));
        assert!(finite(-0.0));
        assert!(finite(f64::MAX));
        assert!(!finite(f64::NAN));
        assert!(!finite(f64::INFINITY));
        assert!(!finite(f64::NEG_INFINITY));
    }

    #[test]
    fn all_finite_and_bool_str_pin_copies() {
        assert!(all_finite(&[]));
        assert!(all_finite(&[0.0, -0.0, f64::MAX, f64::MIN]));
        assert!(!all_finite(&[1.0, f64::NAN]));
        assert!(!all_finite(&[f64::INFINITY]));
        assert!(!all_finite(&[1.0, f64::NEG_INFINITY]));
        assert_eq!(bool_str(true), "true");
        assert_eq!(bool_str(false), "false");
    }

    #[test]
    fn finite_clamp_clamps_finite_and_falls_back_otherwise() {
        assert_eq!(finite_clamp(0.5, 0.0, 1.0, 0.25), 0.5);
        assert_eq!(finite_clamp(-1.0, 0.0, 1.0, 0.25), 0.0);
        assert_eq!(finite_clamp(2.0, 0.0, 1.0, 0.25), 1.0);
        assert_eq!(finite_clamp(f32::NAN, 0.0, 1.0, 0.25), 0.25);
        assert_eq!(finite_clamp(f32::INFINITY, 0.0, 1.0, 0.25), 0.25);
        assert_eq!(finite_clamp(f32::NEG_INFINITY, 0.0, 1.0, 0.25), 0.25);
    }

    #[test]
    fn wide_encodes_utf16_with_nul_terminator() {
        assert_eq!(wide(""), vec![0]);
        assert_eq!(wide("ab"), vec![0x61, 0x62, 0]);
        // Non-BMP input becomes a surrogate pair before the terminator.
        assert_eq!(wide("\u{1f980}"), vec![0xd83e, 0xdd80, 0]);
    }

    #[test]
    fn find_bytes_first_offset_or_none() {
        assert_eq!(find_bytes(b"abcabc", b"bc"), Some(1));
        assert_eq!(find_bytes(b"abc", b"abc"), Some(0));
        assert_eq!(find_bytes(b"abc", b"d"), None);
        assert_eq!(find_bytes(b"ab", b"abc"), None);
        assert_eq!(find_bytes(b"", b"a"), None);
    }

    #[test]
    #[should_panic]
    fn find_bytes_empty_needle_panics() {
        let _ = find_bytes(b"abc", b"");
    }

    #[test]
    fn money_formats_units_and_two_digit_cents() {
        assert_eq!(money(0, "USD"), "USD 0.00");
        assert_eq!(money(5, "USD"), "USD 0.05");
        assert_eq!(money(100, "EUR"), "EUR 1.00");
        assert_eq!(money(123_456, "USD"), "USD 1234.56");
    }

    #[test]
    fn reject_duplicate_rejects_seen_only() {
        assert_eq!(reject_duplicate(false, "--flag"), Ok(()));
        assert_eq!(
            reject_duplicate(true, "--flag"),
            Err("--flag given more than once".to_string())
        );
    }

    #[test]
    fn argb_channels_splits_bytes_high_to_low() {
        assert_eq!(argb_channels(0x1122_3344), (0x11, 0x22, 0x33, 0x44));
        assert_eq!(argb_channels(0), (0, 0, 0, 0));
        assert_eq!(argb_channels(u32::MAX), (255, 255, 255, 255));
    }

    #[test]
    fn valid_object_path_pins_legacy_bounds() {
        for ok in ["/a", "/org/freedesktop/DBus", "/a_1/B2"] {
            assert!(valid_object_path(ok), "{ok}");
        }
        assert!(valid_object_path(&format!("/{}", "a".repeat(254))));
        for bad in ["", "/", "a", "/a/", "//a", "/a//b", "/a-b", "/a.b", "/é"] {
            assert!(!valid_object_path(bad), "{bad}");
        }
        assert!(!valid_object_path(&format!("/{}", "a".repeat(255))));
    }

    #[test]
    fn is_word_char_pins_unicode_alphanumeric_and_underscore() {
        for ok in ['a', 'Z', '0', '_', 'é', 'ß'] {
            assert!(is_word_char(ok), "{ok}");
        }
        for bad in [' ', '-', '.', '/', '\n', '\u{300}'] {
            assert!(!is_word_char(bad), "{bad:?}");
        }
    }

    #[test]
    fn clamp_and_truncate_bytes_pin_char_boundaries() {
        // "aé" is 3 bytes: a=0, é=1..3.
        assert_eq!(clamp_boundary("aé", 0), 0);
        assert_eq!(clamp_boundary("aé", 1), 1);
        assert_eq!(clamp_boundary("aé", 2), 1);
        assert_eq!(clamp_boundary("aé", 3), 3);
        assert_eq!(clamp_boundary("aé", usize::MAX), 3);
        assert_eq!(clamp_boundary("", 5), 0);
        assert_eq!(truncate_bytes("aé", 0), "");
        assert_eq!(truncate_bytes("aé", 1), "a");
        assert_eq!(truncate_bytes("aé", 2), "a");
        assert_eq!(truncate_bytes("aé", 3), "aé");
        assert_eq!(truncate_bytes("aé", usize::MAX), "aé");
        assert_eq!(truncate_bytes_string("aé", 0), "");
        assert_eq!(truncate_bytes_string("aé", 2), "a");
        assert_eq!(truncate_bytes_string("aé", 3), "aé");
        assert_eq!(truncate_bytes_string("", 0), "");
    }

    #[test]
    fn hex_val_pins_digit_ranges_and_rejects_others() {
        assert_eq!(hex_val(b'0'), Some(0));
        assert_eq!(hex_val(b'9'), Some(9));
        assert_eq!(hex_val(b'a'), Some(10));
        assert_eq!(hex_val(b'f'), Some(15));
        assert_eq!(hex_val(b'A'), Some(10));
        assert_eq!(hex_val(b'F'), Some(15));
        for bad in [b'g', b'G', b'/', b':', b' ', 0, 255] {
            assert_eq!(hex_val(bad), None, "{bad}");
        }
    }

    #[test]
    fn pad_align_pads_to_alignment_with_zeros() {
        let mut buf = vec![1, 2, 3];
        pad_align(&mut buf, 4);
        assert_eq!(buf, vec![1, 2, 3, 0]);
        pad_align(&mut buf, 4);
        assert_eq!(buf, vec![1, 2, 3, 0]);
        pad_align(&mut buf, 8);
        assert_eq!(buf, vec![1, 2, 3, 0, 0, 0, 0, 0]);
        let mut empty: Vec<u8> = Vec::new();
        pad_align(&mut empty, 8);
        assert!(empty.is_empty());
        let mut one = vec![9];
        pad_align(&mut one, 1);
        assert_eq!(one, vec![9]);
    }

    #[test]
    fn on_off_pins_both_labels() {
        assert_eq!(on_off(true), "on");
        assert_eq!(on_off(false), "off");
    }

    #[test]
    fn escape_colon_equals_field_pins_percent_first() {
        assert_eq!(escape_colon_equals_field(""), "");
        assert_eq!(escape_colon_equals_field("plain"), "plain");
        assert_eq!(escape_colon_equals_field("a:b=c"), "a%3Ab%3Dc");
        assert_eq!(escape_colon_equals_field("100%"), "100%25");
        assert_eq!(escape_colon_equals_field("%3A"), "%253A");
        assert_eq!(escape_colon_equals_field("a\nb"), "a%0Ab");
        assert_eq!(escape_colon_equals_field("a\tb\rc"), "a\tb\rc");
    }

    #[test]
    fn escape_percent_field_pins_percent_first() {
        assert_eq!(escape_percent_field(""), "");
        assert_eq!(escape_percent_field("plain"), "plain");
        assert_eq!(escape_percent_field("a\tb\nc\rd"), "a%09b%0Ac%0Dd");
        assert_eq!(escape_percent_field("100%"), "100%25");
        assert_eq!(escape_percent_field("%09"), "%2509");
        assert_eq!(escape_percent_field("a:b=c|d,e"), "a:b=c|d,e");
    }

    #[test]
    fn last_line_or_no_output_pins_trim_and_fallback() {
        assert_eq!(last_line_or_no_output(""), "no output");
        assert_eq!(last_line_or_no_output("  \n\t \n"), "no output");
        assert_eq!(last_line_or_no_output("only"), "only");
        assert_eq!(last_line_or_no_output("first\n  last  \n"), "last");
        assert_eq!(last_line_or_no_output("first\r\nsecond\r\n"), "second");
        assert_eq!(
            last_line_or_no_output("\n\n  spaced line \n\n"),
            "spaced line"
        );
    }

    #[test]
    fn bounded_join_drops_whole_lines_past_the_bound() {
        let lines = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(bounded_join(lines(&[]), 8), "");
        assert_eq!(bounded_join(lines(&["ab", "cd"]), 5), "ab\ncd");
        assert_eq!(bounded_join(lines(&["ab", "cd"]), 4), "ab");
        assert_eq!(bounded_join(lines(&["abcdef", "x"]), 5), "");
        assert_eq!(bounded_join(lines(&["ab", "cdef", "x"]), 5), "ab");
        assert_eq!(bounded_join(lines(&["", "ab"]), 2), "ab");
    }

    #[test]
    fn plain_uint_accepts_only_canonical_digits() {
        for ok in ["0", "1", "9", "10", "123456"] {
            assert!(plain_uint(ok), "{ok}");
        }
        for bad in ["", "00", "01", "-1", "+1", "1.0", " 1", "1 ", "1a", "é"] {
            assert!(!plain_uint(bad), "{bad}");
        }
    }

    #[test]
    fn is_sha256_hex_pins_length_and_hex_digits() {
        assert!(is_sha256_hex(&"0".repeat(64)));
        assert!(is_sha256_hex(&"aF".repeat(32)));
        assert!(!is_sha256_hex(&"0".repeat(63)));
        assert!(!is_sha256_hex(&"0".repeat(65)));
        assert!(!is_sha256_hex(&format!("{}g", "0".repeat(63))));
        assert!(!is_sha256_hex(""));
    }

    #[test]
    fn argv_strings_copies_parts_in_order() {
        assert_eq!(argv_strings(&[]), Vec::<String>::new());
        assert_eq!(argv_strings(&["only"]), ["only"]);
        assert_eq!(
            argv_strings(&["gsettings", "set", "", "a b", "é"]),
            ["gsettings", "set", "", "a b", "é"]
        );
    }

    #[test]
    fn param_or_substitutes_default_for_missing_or_empty() {
        let params = [Some(3), None, Some(0)];
        assert_eq!(param_or(&params, 0, 9), 3);
        assert_eq!(param_or(&params, 1, 9), 9);
        assert_eq!(param_or(&params, 2, 9), 0);
        assert_eq!(param_or(&params, 3, 9), 9);
        assert_eq!(param_or(&[], 0, 9), 9);
    }

    #[test]
    fn clean_id_and_label_trim_and_reject_controls() {
        assert_eq!(clean_id("  app.one  ").as_deref(), Some("app.one"));
        assert_eq!(clean_id(""), None);
        assert_eq!(clean_id("   "), None);
        assert_eq!(clean_id(&"x".repeat(128)).map(|s| s.len()), Some(128));
        assert_eq!(clean_id(&"x".repeat(129)), None);
        assert_eq!(clean_id("a\tb"), None);
        assert_eq!(clean_label("  Files  ", 10).as_deref(), Some("Files"));
        assert_eq!(clean_label("", 10), None);
        assert_eq!(clean_label("   ", 10), None);
        assert_eq!(clean_label("éé", 2).as_deref(), Some("éé"));
        assert_eq!(clean_label("ééé", 2), None);
        assert_eq!(clean_label("a\nb", 10), None);
    }

    #[test]
    fn write_offset_error_pins_plain_and_offset_forms() {
        struct E(&'static str, usize);
        impl std::fmt::Display for E {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write_offset_error(f, self.0, self.1)
            }
        }
        assert_eq!(E("boom", usize::MAX).to_string(), "boom");
        assert_eq!(E("boom", 0).to_string(), "boom (at byte 0)");
        assert_eq!(E("boom", 42).to_string(), "boom (at byte 42)");
        assert_eq!(E("", 7).to_string(), " (at byte 7)");
    }

    #[test]
    fn xml_escape_pins_ampersand_first() {
        assert_eq!(xml_escape(""), "");
        assert_eq!(xml_escape("plain"), "plain");
        assert_eq!(xml_escape("a&b<c>d\"e"), "a&amp;b&lt;c&gt;d&quot;e");
        assert_eq!(xml_escape("&lt;"), "&amp;lt;");
        assert_eq!(xml_escape("'"), "'");
    }

    #[test]
    fn xml_escape_with_apos_pins_apostrophe() {
        assert_eq!(xml_escape_with_apos(""), "");
        assert_eq!(xml_escape_with_apos("plain"), "plain");
        assert_eq!(
            xml_escape_with_apos("a&b<c>d\"e'f"),
            "a&amp;b&lt;c&gt;d&quot;e&apos;f"
        );
        assert_eq!(xml_escape_with_apos("&apos;"), "&amp;apos;");
        assert_eq!(xml_escape_with_apos("&lt;"), "&amp;lt;");
    }

    #[test]
    fn html_escape_pins_numeric_apostrophe_and_passthrough() {
        assert_eq!(html_escape(""), "");
        assert_eq!(html_escape("plain"), "plain");
        assert_eq!(
            html_escape("a&b<c>d\"e'f"),
            "a&amp;b&lt;c&gt;d&quot;e&#39;f"
        );
        assert_eq!(html_escape("&#39;"), "&amp;#39;");
        // Newlines, tabs, controls, and non-ASCII pass through
        // exactly as the mail/calendar/browser copies behaved.
        assert_eq!(html_escape("a\nb\tc\u{1}é"), "a\nb\tc\u{1}é");
        let mut out = String::from("prefix:");
        html_escape_into(&mut out, "<x>");
        assert_eq!(out, "prefix:&lt;x&gt;");
    }

    #[test]
    fn utf8_args_collects_and_rejects_non_utf8() {
        use std::ffi::OsString;
        assert_eq!(
            utf8_args([OsString::from("a"), OsString::from("é")].into_iter()),
            Ok(vec!["a".to_string(), "é".to_string()])
        );
        assert_eq!(utf8_args(std::iter::empty()), Ok(Vec::<String>::new()));
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            assert_eq!(
                utf8_args([OsString::from_vec(vec![0xff])].into_iter()),
                Err("argument is not valid UTF-8".to_string())
            );
        }
    }

    #[test]
    fn oauth_flat_json_and_attr_encoding_pins() {
        let json = r#"{"access_token":"a\"b\\c\nd","expires_in":3600,"neg":-42}"#;
        assert_eq!(
            json_string(json, "access_token", 64, false).as_deref(),
            Some("a\"b\\c\nd")
        );
        assert_eq!(json_string(json, "access_token", 3, false), None);
        assert_eq!(
            json_string(json, "access_token", 3, true).as_deref(),
            Some("a\"b")
        );
        assert_eq!(json_string(json, "missing", 64, false), None);
        assert_eq!(json_string(r#"{"k":"unterminated"#, "k", 64, false), None);
        assert_eq!(json_number(json, "expires_in"), Some(3600));
        assert_eq!(json_number(json, "neg"), Some(-42));
        assert_eq!(json_number(json, "missing"), None);
        let long = format!(r#"{{"n":{}}}"#, "9".repeat(64));
        assert_eq!(json_number(&long, "n"), None);
        // Attr-chars pass through; space, quote, percent, and
        // non-ASCII bytes percent-encode uppercase.
        assert_eq!(
            percent_encode_attr("a!#$&+-.^_`|~09azAZ"),
            "a!#$&+-.^_`|~09azAZ"
        );
        assert_eq!(percent_encode_attr("a b\"c%d\u{e9}"), "a%20b%22c%25d%C3%A9");
        assert_eq!(percent_encode_attr(""), "");
    }

    #[test]
    fn percent_decode_lossy_pins_mail_browser_app_copies() {
        assert_eq!(percent_decode_lossy(""), "");
        assert_eq!(percent_decode_lossy("plain"), "plain");
        assert_eq!(percent_decode_lossy("My%20Docs"), "My Docs");
        assert_eq!(percent_decode_lossy("%41%42%63"), "ABc");
        // Bare/truncated/non-hex escapes pass through literally.
        assert_eq!(percent_decode_lossy("100%"), "100%");
        assert_eq!(percent_decode_lossy("%2"), "%2");
        assert_eq!(percent_decode_lossy("%zz"), "%zz");
        assert_eq!(percent_decode_lossy("%2G"), "%2G");
        // '+' is literal without the plus variant, space with it.
        assert_eq!(percent_decode_lossy("a+b"), "a+b");
        assert_eq!(percent_decode_plus_lossy("a+b"), "a b");
        assert_eq!(percent_decode_plus_lossy("a%2Bb"), "a+b");
        // Decoded bytes are lossy UTF-8; multibyte input is safe.
        assert_eq!(percent_decode_lossy("%C3%A9"), "\u{e9}");
        assert_eq!(percent_decode_lossy("%FF"), "\u{fffd}");
        assert_eq!(percent_decode_lossy("%\u{e9}"), "%\u{e9}");
        // Signed escapes stay literal in the strict helpers:
        // '+' is literal, or a space in the plus variant.
        assert_eq!(percent_decode_lossy("%+f"), "%+f");
        assert_eq!(percent_decode_lossy("%+1"), "%+1");
        assert_eq!(percent_decode_plus_lossy("%+f"), "% f");
        assert_eq!(percent_decode_plus_lossy("%+1"), "% 1");
    }

    #[test]
    fn percent_decode_signed_lossy_pins_from_str_radix_copies() {
        // The from_str_radix copies decoded "+X" as byte X.
        assert_eq!(percent_decode_signed_lossy("%+f"), "\u{f}");
        assert_eq!(percent_decode_signed_lossy("%+1"), "\u{1}");
        assert_eq!(percent_decode_signed_lossy("%+F"), "\u{f}");
        assert_eq!(percent_decode_signed_lossy("a%+fb"), "a\u{f}b");
        assert_eq!(percent_decode_plus_signed_lossy("%+f"), "\u{f}");
        assert_eq!(percent_decode_plus_signed_lossy("%+1"), "\u{1}");
        // Ordinary escapes and plus handling are unchanged.
        assert_eq!(percent_decode_signed_lossy("%41%42"), "AB");
        assert_eq!(percent_decode_signed_lossy("a+b"), "a+b");
        assert_eq!(percent_decode_plus_signed_lossy("a+b"), "a b");
        assert_eq!(percent_decode_plus_signed_lossy("a%2Bb"), "a+b");
        // Only a leading '+' before one hex digit is signed:
        // every other malformed escape stays literal.
        assert_eq!(percent_decode_signed_lossy("%+g"), "%+g");
        assert_eq!(percent_decode_signed_lossy("%++"), "%++");
        assert_eq!(percent_decode_signed_lossy("%f+"), "%f+");
        assert_eq!(percent_decode_signed_lossy("%-f"), "%-f");
        assert_eq!(percent_decode_signed_lossy("%+"), "%+");
        assert_eq!(percent_decode_plus_signed_lossy("%+g"), "% g");
        assert_eq!(percent_decode_signed_lossy("%\u{e9}"), "%\u{e9}");
        assert_eq!(percent_decode_signed_lossy("%+\u{e9}"), "%+\u{e9}");
    }
}
