//! Transactional batch apply for Settings backend plans.
//!
//! Single-row apply already exists (`settings::system_plan_suffix`
//! executes one [`BackendPlan`] and renders an honest suffix).
//! What was missing is the multi-row story profiles, bundle
//! import, and "apply all" need:
//!
//! - **Ordered execution with dependencies**: a step may
//!   declare `depends_on` ids; steps run in topological order
//!   and a step whose dependency did not apply is skipped with
//!   that reason instead of running against a half-applied
//!   system (e.g. set Wi-Fi network only after radio on).
//! - **Confirmation aggregation**: plans flagged
//!   `confirmation_required` are collected up front so the UI
//!   asks once ("3 changes need confirmation") instead of
//!   prompting per row; unconfirmed gated steps are reported
//!   `NeedsConfirmation`, never silently run or dropped.
//! - **Verify-after-apply**: after a step applies, the engine
//!   re-reads the system and compares. Read-back checks are
//!   derived from the applied plan's own argv
//!   ([`read_back_checks`]: `gsettings set` -> `gsettings
//!   get`, `defaults write` -> `defaults read`, audio writes
//!   -> the same tool's volume/mute query, `lpoptions`
//!   default/options -> `lpstat -d` / `lpoptions` listing,
//!   radios -> `nmcli radio` / `rfkill list` parsed state,
//!   time zone/locale -> each tool's get form, display
//!   mode -> the `*` current mode in `xrandr --query`,
//!   Windows volume/brightness/culture -> the same fixed
//!   PowerShell templates in get mode, and the other stock
//!   tools with a query form); a step
//!   may instead carry
//!   an explicit `verify_key` for the caller-supplied
//!   verifier. A mismatch is reported `VerifyFailed` even
//!   though the command exited 0 (some tools exit 0 and
//!   change nothing). Plans with no derivable read-back apply
//!   unverified and say so (`verified: false`), never
//!   silently upgraded.
//! - **Rollback**: each step may carry an inverse plan. On
//!   failure, policy decides: stop and roll back everything
//!   already applied (reverse order), continue best-effort,
//!   or stop without rollback. Rollback outcomes are reported
//!   per step; a failed rollback is loud, never hidden.
//! - **Dry run**: full ordering/gating report, zero execution.
//! - **Journal**: every run appends bounded, redacted journal
//!   entries (ids + outcomes only, no values) that persist as
//!   plain text and reload tolerantly, so Settings can show
//!   "last applied 12 changes, 1 stored-only" honestly.
//!
//! Honesty contract unchanged: `Applied` only when a backend
//! actually ran and succeeded (and verified, when a verifier
//! is supplied). No telemetry, argv only via the existing
//! [`CommandRunner`] seam; tests inject [`MockRunner`].
//!
//! Validated honest bounded transitions: step/via/dependency
//! identities must carry a visible alphanumeric with no
//! invisible/default-ignorable material and are refused —
//! never sanitized into a different identity; folded duplicate
//! identities refuse in either order. Plans are judged before
//! execution (alternative/argv/token budgets, credential-shaped
//! argv refused, never echoed), config keys are judged folded
//! (case/separator/fullwidth/circled/combining/invisible/
//! confusable/accented spellings restrict, never grant: a
//! respelled key tombstones its exact twin in either order and
//! reports stored-only), read-back derivation refuses hostile
//! or garbage state spellings instead of guessing, journal
//! serialization is bounded, injection-proof, and reparses to
//! the tightened (most-restrictive-duplicate) state, and every
//! Debug/Display/label/summary render is bounded with
//! credential redaction. Benign in-cap state is exact.
//!
//! Owed verification is named in [`TESTING_BACKLOG_OWED`] and
//! is not claimed done.

use crate::settings::{Settings, Snapshot};
use crate::settings_backends::{execute_plan, ApplyOutcome, BackendPlan, CommandRunner};

/// Owed verification, named in every bundle report:
/// real-hardware apply-engine smoke on Windows/macOS/Linux
/// (batch apply/rollback, read-back verification against the
/// stock tools, confirmation gating, journal persistence).
/// Owner: chief/hardware. Not claimed done.
pub const TESTING_BACKLOG_OWED: &str = "owner chief/hardware: real-hardware apply-engine smoke on Windows/macOS/Linux (batch apply/rollback, read-back verification, confirmation gating, journal persistence); not claimed done";

pub const MAX_STEPS: usize = 128;
pub const MAX_JOURNAL_ENTRIES: usize = 512;
pub const MAX_ID_CHARS: usize = 96;
/// Dependency ids per step; more can name no real batch.
pub const MAX_DEPENDS_ON: usize = MAX_STEPS;
/// Backend alternatives per plan, argv steps per alternative,
/// tokens per argv step, and bytes per token (the fixed
/// PowerShell templates are ~1.5 KiB). Forged plans past these
/// budgets refuse before any executor sees them.
pub const MAX_ALTERNATIVES: usize = 16;
pub const MAX_ARGV_STEPS: usize = 32;
pub const MAX_ARGV_TOKENS: usize = 64;
pub const MAX_ARGV_TOKEN_BYTES: usize = 8192;
pub const MAX_LABEL_CHARS: usize = 256;
pub const MAX_VERIFY_KEY_CHARS: usize = 256;
/// Changed config keys judged per batch; past this the batch
/// restrictive-resets (nothing executes, stored-only report).
pub const MAX_CHANGED_KEYS: usize = 1024;
/// Forged report/journal vecs are scanned only in a bounded
/// window; benign reports and journals are far below it.
pub const MAX_REPORT_SCAN: usize = 512;
const MAX_JOURNAL_SCAN: usize = 4096;
/// Journal text past the on-disk cap is refused whole
/// (restrictive reset) without scanning the flood.
pub const MAX_JOURNAL_TEXT_BYTES: usize = 512 * 1024;
/// Read-back stdout past this, or carrying invisible/control
/// material, never verifies.
pub const MAX_READBACK_STDOUT_BYTES: usize = 256 * 1024;

/// Unicode general category Cf (format) characters, by range.
/// Note: these invisible/combining tables are pinned to the
/// Unicode version current when written; on a Unicode bump,
/// re-check the Cf/default-ignorable and combining-mark ranges
/// for newly assigned code points. Key folding below also drops
/// every unmapped character, so a newly assigned mark still
/// cannot respell a restrictive key past the fold.
pub fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{00ad}'
        | '\u{0600}'..='\u{0605}'
        | '\u{061c}'
        | '\u{06dd}'
        | '\u{070f}'
        | '\u{0890}'..='\u{0891}'
        | '\u{08e2}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}'
        | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}'
        | '\u{110bd}'
        | '\u{110cd}'
        | '\u{13430}'..='\u{1343f}'
        | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d182}'
        | '\u{e0001}'
        | '\u{e0020}'..='\u{e007f}'
    )
}

/// Whole invisible/default-ignorable class: Cf, variation
/// selectors, tags (whole U+E0000..=U+E0FFF block), alphanumeric
/// fillers (U+115F/U+1160/U+3164/U+FFA0), Braille blank U+2800,
/// Khmer inherent, grapheme joiner, unassigned Specials, and
/// Zl/Zp separators.
pub fn is_invisible_char(c: char) -> bool {
    is_format_char(c)
        || matches!(c,
            '\u{034f}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180d}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2065}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{e0000}'..='\u{e0fff}'
        )
}

fn has_forbidden_text_char(text: &str) -> bool {
    text.chars().any(|c| c.is_control() || is_invisible_char(c))
}

/// Identity judgement: at least one visible alphanumeric.
/// Invisible-only or punctuation-only identities are refused,
/// never sanitized into a different identity.
fn has_visible_alphanumeric(text: &str) -> bool {
    text.chars()
        .take(512)
        .any(|c| c.is_alphanumeric() && !is_invisible_char(c))
}

fn sanitize(s: &str, max_chars: usize) -> String {
    s.chars()
        .take(max_chars.saturating_mul(4).saturating_add(64))
        .filter(|c| !c.is_control() && !is_invisible_char(*c))
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_string()
}

fn tail_hash(text: &str) -> u64 {
    let bytes = text.as_bytes();
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in bytes
        .iter()
        .take(256)
        .chain(bytes[bytes.len().saturating_sub(256)..].iter())
    {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Render at most `max_chars` clean chars; overflow keeps head,
/// true byte length, and a tail hash. Benign in-cap text with no
/// control/invisible or credential-shaped material is exact;
/// credential-shaped values are redacted (see below).
fn bounded_render(text: &str, max_chars: usize) -> String {
    if text.len() <= max_chars.saturating_mul(4).saturating_add(128)
        && text.chars().take(max_chars + 1).count() <= max_chars
        && !has_forbidden_text_char(text)
    {
        return redact_credentials(text);
    }
    let head = redact_credentials(&sanitize(text, max_chars));
    format!("{head}...({} bytes, {:016x})", text.len(), tail_hash(text))
}

/// Bound a hostile string before echoing it in a message/Debug.
pub fn bounded_echo(text: &str) -> String {
    bounded_render(text, 32)
}

/// Judge before clone: benign bounded text clones exactly;
/// hostile/flood text is stored only as its bounded render.
fn bounded_owned(text: &str) -> String {
    bounded_render(text, 256)
}

/// Credential-shaped values never echo through a render: a
/// marker word (`password`, `token`, `api-key`, `bearer`, ...)
/// followed by an assignment or a space-separated value, and
/// URL userinfo passwords, redact the value. The marker itself
/// and benign text (`guest helper`, `tokenizer`, a lone
/// `password`) are exact. Callers pass only bounded text (a
/// short string or a sanitized head), so the scan is linear in
/// a bounded input; a secret extending past the head is cut
/// with the head and its in-head part redacts.
fn redact_credentials(text: &str) -> String {
    // URL userinfo: scheme://user:password@host.
    let mut text = text.to_string();
    if let Some(scheme_end) = text.find("://") {
        let rest = &text[scheme_end + 3..];
        let seg_len = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#'))
            .unwrap_or(rest.len());
        let segment = &rest[..seg_len];
        if let Some(at) = segment.rfind('@') {
            if let Some(colon) = segment[..at].find(':') {
                let start = scheme_end + 3 + colon + 1;
                let end = scheme_end + 3 + at;
                text.replace_range(start..end, "[redacted]");
            }
        }
    }
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let byte_at = |i: usize| chars.get(i).map(|(b, _)| *b).unwrap_or(text.len());
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i].1;
        if !c.is_alphanumeric() || is_invisible_char(c) {
            out.push(c);
            i += 1;
            continue;
        }
        // One word, with internal `-`/`_`/`.` between letters
        // (`api-key`, `user_password`) and encoded letters or
        // separators inside it (`pass%77ord`, `pass&#119;ord`
        // judge as `password`; an encoded assignment separator
        // ends the word and is judged in the lookahead below).
        let word_start = i;
        let mut j = i;
        while j < chars.len() {
            let wc = chars[j].1;
            if wc.is_alphanumeric() && !is_invisible_char(wc) {
                j += 1;
            } else if matches!(wc, '-' | '_' | '.')
                && j + 1 < chars.len()
                && chars[j + 1].1.is_alphanumeric()
            {
                j += 1;
            } else if matches!(wc, '%' | '&') {
                match crate::settings_change_history::credential_escape_at(&text[byte_at(j)..]) {
                    Some((len, decoded))
                        if (decoded.is_alphanumeric()
                            || matches!(decoded, '-' | '_' | '.' | '%' | '&'))
                            && j + len < chars.len()
                            && (chars[j + len].1.is_alphanumeric()
                                || matches!(chars[j + len].1, '%' | '&')) =>
                    {
                        j += len;
                    }
                    // Escape-shaped shield inside or after
                    // the name (`pass&#` plus multibyte
                    // symbols plus `=value`): part of the
                    // marker spelling, no name letters, so
                    // the assignment/value after it judges
                    // against the name as spelled and the
                    // benign twin stays exact.
                    _ => match crate::settings_change_history::credential_escape_shield_len(
                        &text[byte_at(j)..],
                    ) {
                        Some((_, char_len)) => j += char_len,
                        None => break,
                    },
                }
            } else {
                break;
            }
        }
        let word = &text[byte_at(word_start)..byte_at(j)];
        let decoded_word = crate::settings_change_history::decode_credential_escapes(word);
        let components: Vec<String> = decoded_word
            .split(['-', '_', '.'])
            .map(|part| {
                part.chars()
                    .filter_map(|pc| {
                        fold_key_char(pc).or_else(|| {
                            pc.is_alphanumeric()
                                .then(|| pc.to_lowercase().next().unwrap_or(pc))
                        })
                    })
                    .collect()
            })
            .collect();
        let marker_name = crate::settings_change_history::credential_name_judgement(&components);
        // Look ahead for `=value`, `: value`, `%3Dvalue`, or a
        // space-separated value.
        let mut k = j;
        while k < chars.len() && chars[k].1 == ' ' {
            k += 1;
        }
        let mut had_space = k > j;
        let mut assignment = false;
        let mut value_at = k;
        if k < chars.len() && matches!(chars[k].1, '=' | ':' | '\u{ff1d}' | '\u{ff1a}') {
            assignment = true;
            value_at = k + 1;
        } else if k < chars.len() {
            // Encoded assignment/space separator (`%3D`, `%3A`,
            // `&#61;`, `%20`) judges as its decoded twin.
            if let Some((len, decoded)) =
                crate::settings_change_history::credential_escape_at(&text[byte_at(k)..])
            {
                if matches!(decoded, '=' | ':') {
                    assignment = true;
                    value_at = k + len;
                } else if decoded == ' ' {
                    had_space = true;
                    value_at = k + len;
                }
            }
        }
        if assignment {
            while value_at < chars.len() && chars[value_at].1 == ' ' {
                value_at += 1;
            }
        }
        // The value word, folded, for the benign exemption:
        // boolean/policy values (`password=true`) and policy
        // nouns (`password manager`, `password on wake`) are
        // not credential material and stay exact.
        let value_word: String = {
            let mut v = String::new();
            let mut vi = value_at;
            if vi < chars.len() && matches!(chars[vi].1, '"' | '\'') {
                vi += 1;
            }
            while vi < chars.len() && chars[vi].1.is_alphanumeric() && v.len() < 24 {
                if let Some(m) = fold_key_char(chars[vi].1) {
                    v.push(m);
                }
                vi += 1;
            }
            v
        };
        let marker = marker_name
            && (assignment || had_space)
            && !crate::settings_change_history::credential_benign_value(&value_word, assignment);
        let value_present = value_at < chars.len()
            && !matches!(
                chars[value_at].1,
                ' ' | ',' | ';' | ')' | ']' | '}' | '>' | '&'
            );
        if !marker || !value_present {
            out.push_str(word);
            i = j;
            continue;
        }
        // Keep the marker and separator exact; redact the value.
        out.push_str(&text[byte_at(word_start)..byte_at(value_at)]);
        let quote = matches!(chars[value_at].1, '"' | '\'').then(|| chars[value_at].1);
        if let Some(q) = quote {
            out.push(q);
            value_at += 1;
        }
        out.push_str("[redacted]");
        // The value is the whole phrase to the next delimiter,
        // not one token: a multi-word passphrase, a header
        // scheme plus blob (`authorization: Bearer <blob>`),
        // and a nested marker (`session cookie <blob>`) must
        // not leak past the first word.
        let mut end = value_at;
        while end < chars.len() {
            let vc = chars[end].1;
            let stop = match quote {
                Some(q) => vc == q,
                None => matches!(vc, ',' | ';' | ')' | ']' | '}' | '>' | '&' | '"' | '\''),
            };
            if stop {
                break;
            }
            end += 1;
        }
        if let Some(q) = quote {
            if end < chars.len() {
                out.push(q);
                end += 1;
            }
        }
        i = end;
    }
    out
}

fn bounded_debug_items<T>(items: &[T], render: impl Fn(&T) -> String) -> Vec<String> {
    let mut out: Vec<String> = items.iter().take(8).map(|i| render(i)).collect();
    if items.len() > 8 {
        out.push(format!("...({} total)", items.len()));
    }
    out
}

/// Combining-mark ranges (the same table the color/fonts key
/// fold uses). Marks outside these ranges are still dropped by
/// `fold_key_char`, which maps only known letter spellings and
/// drops everything else, so the category is covered
/// generatively rather than by this list alone.
fn is_combining_mark(c: char) -> bool {
    matches!(c,
        '\u{0300}'..='\u{036f}' | '\u{0483}'..='\u{0489}'
        | '\u{0591}'..='\u{05bd}' | '\u{05bf}'
        | '\u{05c1}'..='\u{05c2}' | '\u{05c4}'..='\u{05c7}'
        | '\u{0610}'..='\u{061a}' | '\u{064b}'..='\u{065f}'
        | '\u{0670}' | '\u{06d6}'..='\u{06dc}'
        | '\u{06df}'..='\u{06e4}' | '\u{06e7}'..='\u{06e8}'
        | '\u{06ea}'..='\u{06ed}' | '\u{0711}'
        | '\u{0730}'..='\u{074a}' | '\u{07a6}'..='\u{07b0}'
        | '\u{07eb}'..='\u{07f3}' | '\u{0816}'..='\u{082d}'
        | '\u{0859}'..='\u{085b}' | '\u{08d3}'..='\u{0902}'
        | '\u{0e31}' | '\u{0e34}'..='\u{0e3a}'
        | '\u{0e47}'..='\u{0e4e}' | '\u{1ab0}'..='\u{1aff}'
        | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20ff}'
        | '\u{2cef}'..='\u{2cf1}' | '\u{2de0}'..='\u{2dff}'
        | '\u{302a}'..='\u{302f}' | '\u{3099}'..='\u{309a}'
        | '\u{a66f}'..='\u{a672}' | '\u{a674}'..='\u{a67d}'
        | '\u{a69e}'..='\u{a69f}' | '\u{a6f0}'..='\u{a6f1}'
        | '\u{a8e0}'..='\u{a8f1}' | '\u{a926}'..='\u{a92d}'
        | '\u{a947}'..='\u{a951}' | '\u{fb1e}'
        | '\u{fe20}'..='\u{fe2f}' | '\u{101fd}'
        | '\u{102e0}' | '\u{10376}'..='\u{1037a}'
        | '\u{10a01}'..='\u{10a0f}' | '\u{1d165}'..='\u{1d169}'
        | '\u{1d16d}'..='\u{1d172}' | '\u{1d17b}'..='\u{1d182}'
        | '\u{1d185}'..='\u{1d18b}' | '\u{1d1aa}'..='\u{1d1ad}'
        | '\u{1d242}'..='\u{1d244}' | '\u{1da00}'..='\u{1daaf}'
        | '\u{1e000}'..='\u{1e02a}' | '\u{1e130}'..='\u{1e136}'
        | '\u{e0100}'..='\u{e01ef}')
}

/// Fold one character of a config key (or a profile identity
/// being judged against a grant) to its ASCII identity letter,
/// or `None` for material that is dropped: control/invisible
/// padding, combining marks, separators, punctuation, and any
/// other unmapped character. Mapped spellings are the same
/// classes the color/fonts fold uses — case, fullwidth, circled,
/// Cyrillic/Greek confusables, accented Latin to its base —
/// extended generatively over the regular Unicode blocks
/// (parenthesized/regional/squared letters, mathematical
/// alphanumeric styles, Latin Extended) so a respelling is
/// judged as the key it imitates. Dropping unmapped material
/// means padding and marks never count toward any length bound
/// and can never shield a restrictive key. This fold judges
/// identity only; it never grants (callers require the exact
/// spelling for a grant).
fn fold_key_char(c: char) -> Option<char> {
    if c.is_control() || is_invisible_char(c) || is_combining_mark(c) {
        return None;
    }
    let n = c as u32;
    // Regular letter blocks, by formula: fullwidth, circled and
    // parenthesized letters, regional indicators, squared and
    // negative circled/squared letters.
    let block_letter = match n {
        0xff21..=0xff3a => Some(n - 0xff21),
        0xff41..=0xff5a => Some(n - 0xff41),
        0x24b6..=0x24cf => Some(n - 0x24b6),
        0x24d0..=0x24e9 => Some(n - 0x24d0),
        0x249c..=0x24b5 => Some(n - 0x249c),
        0x1f1e6..=0x1f1ff => Some(n - 0x1f1e6),
        0x1f130..=0x1f149 => Some(n - 0x1f130),
        0x1f150..=0x1f169 => Some(n - 0x1f150),
        0x1f170..=0x1f189 => Some(n - 0x1f170),
        // Mathematical alphanumeric styles: thirteen blocks of
        // capital A-Z followed by small a-z (a few holes are
        // reserved code points; folding them is restrictive
        // only, never a grant).
        0x1d400..=0x1d6a3 => {
            let offset = (n - 0x1d400) % 52;
            Some(if offset < 26 { offset } else { offset - 26 })
        }
        _ => None,
    };
    if let Some(offset) = block_letter {
        return char::from_u32(u32::from(b'a') + offset);
    }
    if c.is_ascii_alphanumeric() {
        return Some(c.to_ascii_lowercase());
    }
    // Fullwidth digits/punctuation fold like their ASCII twins;
    // punctuation then drops below.
    let c = match c {
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(n - 0xfee0).unwrap_or(c),
        _ => c,
    };
    if c.is_ascii_alphanumeric() {
        return Some(c.to_ascii_lowercase());
    }
    let mapped = match c {
        // Cyrillic lookalikes of Latin letters (small + capital),
        // the color/fonts table plus its capital twins.
        '\u{0430}' | '\u{0410}' => 'a',
        '\u{0435}' | '\u{0415}' | '\u{0451}' | '\u{0401}' | '\u{044d}' | '\u{042d}'
        | '\u{0454}' | '\u{0404}' => 'e',
        '\u{043e}' | '\u{041e}' | '\u{0444}' | '\u{0424}' | '\u{044e}' | '\u{042e}' => 'o',
        '\u{0440}' | '\u{0420}' => 'p',
        '\u{0441}' | '\u{0421}' => 'c',
        '\u{0445}' | '\u{0425}' => 'x',
        '\u{0443}' | '\u{0423}' => 'y',
        '\u{0456}' | '\u{0406}' | '\u{0458}' | '\u{0408}' | '\u{0457}' | '\u{0407}' => 'i',
        '\u{0455}' | '\u{0405}' => 's',
        '\u{04bb}' | '\u{04ba}' | '\u{043d}' | '\u{041d}' => 'h',
        '\u{043a}' | '\u{041a}' => 'k',
        '\u{043c}' | '\u{041c}' => 'm',
        '\u{0442}' | '\u{0422}' => 't',
        '\u{0432}' | '\u{0412}' | '\u{044a}' | '\u{042a}' | '\u{044b}' | '\u{042b}'
        | '\u{044c}' | '\u{042c}' => 'b',
        '\u{0433}' | '\u{0413}' | '\u{044f}' | '\u{042f}' | '\u{0491}' | '\u{0490}' => 'r',
        '\u{0434}' | '\u{0414}' => 'd',
        '\u{0437}' | '\u{0417}' => '3',
        '\u{043b}' | '\u{041b}' | '\u{043f}' | '\u{041f}' => 'n',
        '\u{0446}' | '\u{0426}' => 'u',
        '\u{0447}' | '\u{0427}' => '4',
        '\u{0448}' | '\u{0428}' | '\u{0449}' | '\u{0429}' => 'w',
        '\u{0431}' | '\u{0411}' => '6',
        '\u{0436}' | '\u{0416}' => 'x',
        '\u{0438}' | '\u{0418}' | '\u{0439}' | '\u{0419}' => 'n',
        '\u{0452}' | '\u{0402}' => 'b',
        '\u{0453}' | '\u{0403}' => 'r',
        '\u{045a}' | '\u{040a}' => 'h',
        '\u{045b}' | '\u{040b}' => 'h',
        '\u{045c}' | '\u{040c}' => 'k',
        '\u{045e}' | '\u{040e}' => 'y',
        '\u{045f}' | '\u{040f}' => 'u',
        // Greek lookalikes of Latin letters (small + capital).
        '\u{03b1}' | '\u{0391}' => 'a',
        '\u{03b2}' | '\u{0392}' => 'b',
        '\u{03b3}' | '\u{0393}' => 'r',
        '\u{03b4}' | '\u{0394}' => 'd',
        '\u{03b5}' | '\u{0395}' => 'e',
        '\u{03b6}' | '\u{0396}' => 'z',
        '\u{03b7}' | '\u{0397}' => 'n',
        '\u{03b8}' | '\u{0398}' => 'o',
        '\u{03b9}' | '\u{0399}' | '\u{03ca}' | '\u{03aa}' => 'i',
        '\u{03ba}' | '\u{039a}' => 'k',
        '\u{03bb}' | '\u{039b}' => 'l',
        '\u{03bc}' | '\u{039c}' => 'm',
        '\u{03bd}' | '\u{039d}' => 'v',
        '\u{03be}' | '\u{039e}' => 'x',
        '\u{03bf}' | '\u{039f}' => 'o',
        '\u{03c0}' | '\u{03a0}' => 'n',
        '\u{03c1}' | '\u{03a1}' => 'p',
        '\u{03c2}' | '\u{03c3}' | '\u{03a3}' | '\u{03f2}' | '\u{03f9}' => 'c',
        '\u{03c4}' | '\u{03a4}' => 't',
        '\u{03c5}' | '\u{03a5}' | '\u{03cb}' | '\u{03ab}' => 'u',
        '\u{03c6}' | '\u{03a6}' => 'o',
        '\u{03c7}' | '\u{03a7}' => 'x',
        '\u{03c8}' | '\u{03a8}' => 'y',
        '\u{03c9}' | '\u{03a9}' => 'w',
        // Accented Latin folds to its base letter: Latin-1,
        // Latin Extended-A/B letter groups, and the Latin
        // Extended Additional base-letter ranges.
        '\u{00e0}'..='\u{00e6}'
        | '\u{00c0}'..='\u{00c6}'
        | '\u{0100}'..='\u{0105}'
        | '\u{01ce}'
        | '\u{01cd}'
        | '\u{01df}'
        | '\u{01de}'
        | '\u{01e1}'
        | '\u{01e0}'
        | '\u{01fb}'
        | '\u{01fa}'
        | '\u{0201}'
        | '\u{0200}'
        | '\u{0203}'
        | '\u{0202}'
        | '\u{0227}'
        | '\u{0226}'
        | '\u{1e00}'..='\u{1e01}'
        | '\u{1ea0}'..='\u{1eb7}' => 'a',
        '\u{1e02}'..='\u{1e07}' => 'b',
        '\u{00e7}' | '\u{00c7}' | '\u{0106}'..='\u{010d}' | '\u{1e08}'..='\u{1e09}' => 'c',
        '\u{00f0}' | '\u{00d0}' | '\u{010e}'..='\u{0111}' | '\u{1e0a}'..='\u{1e13}' => 'd',
        '\u{00e8}'..='\u{00eb}'
        | '\u{00c8}'..='\u{00cb}'
        | '\u{0112}'..='\u{011b}'
        | '\u{0205}'
        | '\u{0204}'
        | '\u{0207}'
        | '\u{0206}'
        | '\u{0229}'
        | '\u{0228}'
        | '\u{1e14}'..='\u{1e1d}'
        | '\u{1eb8}'..='\u{1ec7}' => 'e',
        '\u{1e1e}'..='\u{1e1f}' => 'f',
        '\u{011c}'..='\u{0123}'
        | '\u{01e7}'
        | '\u{01e6}'
        | '\u{01f5}'
        | '\u{01f4}'
        | '\u{1e20}'..='\u{1e21}' => 'g',
        '\u{0124}'..='\u{0127}'
        | '\u{021f}'
        | '\u{021e}'
        | '\u{1e22}'..='\u{1e2b}'
        | '\u{1e96}' => 'h',
        '\u{00ec}'..='\u{00ef}'
        | '\u{00cc}'..='\u{00cf}'
        | '\u{0128}'..='\u{0131}'
        | '\u{01d0}'
        | '\u{01cf}'
        | '\u{0209}'
        | '\u{0208}'
        | '\u{020b}'
        | '\u{020a}'
        | '\u{1e2c}'..='\u{1e2f}'
        | '\u{1ec8}'..='\u{1ecb}' => 'i',
        '\u{0134}'..='\u{0135}' | '\u{01f0}' => 'j',
        '\u{0136}'..='\u{0138}' | '\u{01e9}' | '\u{01e8}' | '\u{1e30}'..='\u{1e35}' => 'k',
        '\u{0139}'..='\u{0142}' | '\u{1e36}'..='\u{1e3b}' => 'l',
        '\u{1e3c}'..='\u{1e43}' => 'm',
        '\u{00f1}'
        | '\u{00d1}'
        | '\u{0143}'..='\u{014b}'
        | '\u{01f9}'
        | '\u{01f8}'
        | '\u{0215}'
        | '\u{0214}'
        | '\u{1e44}'..='\u{1e4b}' => 'n',
        '\u{00f2}'..='\u{00f6}'
        | '\u{00d2}'..='\u{00d6}'
        | '\u{00f8}'
        | '\u{00d8}'
        | '\u{014c}'..='\u{0153}'
        | '\u{01d2}'
        | '\u{01d1}'
        | '\u{01eb}'
        | '\u{01ea}'
        | '\u{01ed}'
        | '\u{01ec}'
        | '\u{01ff}'
        | '\u{01fe}'
        | '\u{020d}'
        | '\u{020c}'
        | '\u{020f}'
        | '\u{020e}'
        | '\u{022b}'
        | '\u{022a}'
        | '\u{022d}'
        | '\u{022c}'
        | '\u{022f}'
        | '\u{022e}'
        | '\u{0231}'
        | '\u{0230}'
        | '\u{1e4c}'..='\u{1e53}'
        | '\u{1ecc}'..='\u{1ee3}' => 'o',
        '\u{1e54}'..='\u{1e57}' => 'p',
        '\u{0154}'..='\u{0159}'
        | '\u{0211}'
        | '\u{0210}'
        | '\u{0213}'
        | '\u{0212}'
        | '\u{1e58}'..='\u{1e5f}' => 'r',
        '\u{00df}'
        | '\u{015a}'..='\u{0161}'
        | '\u{0219}'
        | '\u{0218}'
        | '\u{1e60}'..='\u{1e69}'
        | '\u{1e9b}' => 's',
        '\u{00fe}'
        | '\u{00de}'
        | '\u{0162}'..='\u{0167}'
        | '\u{021b}'
        | '\u{021a}'
        | '\u{1e6a}'..='\u{1e71}'
        | '\u{1e97}' => 't',
        '\u{00f9}'..='\u{00fc}'
        | '\u{00d9}'..='\u{00dc}'
        | '\u{0168}'..='\u{0173}'
        | '\u{01d4}'
        | '\u{01d3}'
        | '\u{01d6}'
        | '\u{01d5}'
        | '\u{01d8}'
        | '\u{01d7}'
        | '\u{01da}'
        | '\u{01d9}'
        | '\u{01dc}'
        | '\u{01db}'
        | '\u{0217}'
        | '\u{0216}'
        | '\u{1e72}'..='\u{1e7b}'
        | '\u{1ee4}'..='\u{1ef1}' => 'u',
        '\u{1e7c}'..='\u{1e7f}' => 'v',
        '\u{0174}'..='\u{0175}' | '\u{1e80}'..='\u{1e89}' | '\u{1e98}' => 'w',
        '\u{1e8a}'..='\u{1e8d}' => 'x',
        '\u{00fd}'
        | '\u{00ff}'
        | '\u{00dd}'
        | '\u{0176}'..='\u{0178}'
        | '\u{0233}'
        | '\u{0232}'
        | '\u{1e8e}'..='\u{1e8f}'
        | '\u{1e99}'
        | '\u{1ef2}'..='\u{1ef9}' => 'y',
        '\u{0179}'..='\u{017e}' | '\u{1e90}'..='\u{1e95}' => 'z',
        '\u{017f}' => 's',
        // Latin Extended-B and IPA letter spellings of the
        // same base letters (horn/stroke/hook forms included).
        '\u{0250}'..='\u{0252}' | '\u{023a}' | '\u{028c}' => 'a',
        '\u{0180}'..='\u{0185}' | '\u{0253}' => 'b',
        '\u{0187}'..='\u{0188}' | '\u{0255}' | '\u{023b}'..='\u{023c}' => 'c',
        '\u{0189}'..='\u{018c}' | '\u{0256}'..='\u{0257}' => 'd',
        '\u{018e}'..='\u{0190}'
        | '\u{0258}'..='\u{025e}'
        | '\u{0246}'..='\u{0247}'
        | '\u{029a}' => 'e',
        '\u{0191}'..='\u{0192}' => 'f',
        '\u{0193}' | '\u{0260}'..='\u{0261}' | '\u{029b}' => 'g',
        '\u{0265}'..='\u{0267}' => 'h',
        '\u{0196}'..='\u{0197}' | '\u{0268}'..='\u{0269}' => 'i',
        '\u{025f}' | '\u{0248}'..='\u{0249}' => 'j',
        '\u{0198}'..='\u{0199}' => 'k',
        '\u{019a}' | '\u{026b}'..='\u{026e}' | '\u{023d}' => 'l',
        '\u{019c}' | '\u{026f}'..='\u{0271}' => 'm',
        '\u{019d}'..='\u{019e}' | '\u{0272}'..='\u{0273}' => 'n',
        '\u{019f}'..='\u{01a1}' | '\u{0275}'..='\u{0278}' | '\u{0254}' => 'o',
        '\u{01a4}'..='\u{01a5}' => 'p',
        '\u{024a}'..='\u{024b}' | '\u{02a0}' => 'q',
        '\u{01a6}' | '\u{0279}'..='\u{027d}' | '\u{0281}' | '\u{024c}'..='\u{024d}' => 'r',
        '\u{01a9}'..='\u{01aa}' | '\u{0282}'..='\u{0283}' | '\u{0286}' | '\u{023f}' => 's',
        '\u{01ab}'..='\u{01ae}' | '\u{0287}'..='\u{0288}' | '\u{023e}' => 't',
        '\u{01af}'..='\u{01b1}' | '\u{0289}'..='\u{028a}' => 'u',
        '\u{01b2}' | '\u{028b}' => 'v',
        '\u{01b3}'..='\u{01b4}' | '\u{028e}' | '\u{024e}'..='\u{024f}' => 'y',
        '\u{01b5}'..='\u{01b7}' | '\u{0290}'..='\u{0293}' | '\u{0240}' => 'z',
        // Small-capital and modifier spellings of Latin letters.
        '\u{1d00}' => 'a',
        '\u{0299}' => 'b',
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
        '\u{a731}' => 's',
        '\u{1d1b}' => 't',
        '\u{1d1c}' => 'u',
        '\u{1d20}' => 'v',
        '\u{1d21}' => 'w',
        '\u{028f}' => 'y',
        '\u{1d22}' => 'z',
        _ => return None,
    };
    Some(mapped)
}

/// Fold a key/identity to at most `max_folded` identity
/// characters; dropped padding/marks/separators do not count
/// toward the bound. `None` once the folded identity exceeds
/// the bound (it can then match no known key or stored
/// profile). The scan is linear in the input, which callers
/// have already bounded in total.
fn fold_identity_key(text: &str, max_folded: usize) -> Option<String> {
    let mut folded = String::new();
    for c in text.chars() {
        if let Some(mapped) = fold_key_char(c) {
            folded.push(mapped);
            if folded.len() > max_folded {
                return None;
            }
        }
    }
    Some(folded)
}

/// Bounded echo for identity/error construction: valid names
/// stay exact; floods keep head, true length, and tail hash.
fn bounded_name(text: &str) -> String {
    bounded_render(text, 128)
}

/// Credential-shaped material present? Judged on the bounded
/// input the caller already capped; redaction is the judge, so
/// rendering and refusal can never disagree.
fn has_credential_material(text: &str) -> bool {
    text.len() <= MAX_ARGV_TOKEN_BYTES && redact_credentials(text) != text
}

/// Identity judgement: bounded, at least one visible
/// alphanumeric, no control/invisible material, no
/// credential-shaped material. Refused identities are never
/// sanitized into a different identity. Byte length is judged
/// before any scan, so a flood identity never scans.
fn valid_identity(text: &str, max_chars: usize) -> bool {
    if text.is_empty() || text.len() > max_chars.saturating_mul(4) {
        return false;
    }
    let mut count = 0usize;
    let mut visible = false;
    for c in text.chars() {
        count += 1;
        if count > max_chars || c.is_control() || is_invisible_char(c) {
            return false;
        }
        if c.is_alphanumeric() {
            visible = true;
        }
    }
    visible && !has_credential_material(text)
}

fn valid_step_id(id: &str) -> bool {
    valid_identity(id, MAX_ID_CHARS)
}

/// Folded identity for duplicate judgement (case/separator/
/// fullwidth/circled/combining/invisible/confusable/accented
/// spellings fold to the identity they imitate; unmapped
/// alphanumeric characters keep their lowercase identity).
/// Judges collisions only; stored identities never rewrite.
fn folded_identity(text: &str, max_folded: usize) -> Option<String> {
    if text.len() > max_folded.saturating_mul(8).saturating_add(64) {
        return None;
    }
    let mut folded = String::new();
    for c in text.chars() {
        if c.is_control() || is_invisible_char(c) || is_combining_mark(c) {
            continue;
        }
        if let Some(mapped) = fold_key_char(c) {
            folded.push(mapped);
        } else if c.is_alphanumeric() {
            folded.extend(c.to_lowercase());
        }
        if folded.len() > max_folded {
            return None;
        }
    }
    (!folded.is_empty()).then_some(folded)
}

/// One argv token judged before any executor/audit surface:
/// bounded, no invisible material, no control material other
/// than the whitespace the fixed script templates carry, and
/// no credential-shaped material.
fn valid_argv_token(token: &str) -> bool {
    token.len() <= MAX_ARGV_TOKEN_BYTES
        && !token
            .chars()
            .any(|c| is_invisible_char(c) || (c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
        && !has_credential_material(token)
}

/// A marker token (`--password`, `wifi-password`, `token`,
/// `--pin`, `--session-id`) followed by a non-benign value
/// token is credential material split across argv, even though
/// neither token alone is. The name judgement is the shared
/// one, so split and assignment forms cannot disagree.
fn argv_marker_value_credential(tokens: &[String]) -> bool {
    tokens.windows(2).any(|pair| {
        let flag = pair[0].trim_start_matches('-');
        if flag.len() > 256 {
            return false;
        }
        let decoded_flag = crate::settings_change_history::decode_credential_escapes(flag);
        let components: Vec<String> = decoded_flag
            .split(['-', '_', '.'])
            .filter_map(|part| folded_identity(part, 64))
            .collect();
        if !crate::settings_change_history::credential_name_judgement(&components) {
            return false;
        }
        let value = pair[1].trim();
        let value_word: String = value
            .chars()
            .take_while(|c| c.is_alphanumeric())
            .filter_map(fold_key_char)
            .collect();
        // A dash-leading value in credential position is
        // material (`--pin -hunter2secret`); only the known
        // help/version flags stand.
        !value.is_empty()
            && !crate::settings_change_history::credential_benign_value(&value_word, false)
            && !matches!(value, "-h" | "--help" | "-v" | "--version" | "--")
    })
}

/// Judge one plan before execution: identity, alternative/
/// argv/token budgets, duplicate folded via names, hostile or
/// credential argv. The label is display text only (bounded
/// and redacted at render), never an identity.
fn validate_plan(plan: &BackendPlan) -> Result<(), BatchError> {
    if !valid_step_id(plan.id) {
        return Err(BatchError::InvalidIdentity(plan.id));
    }
    if plan.alternatives.len() > MAX_ALTERNATIVES {
        return Err(BatchError::PlanTooLarge(plan.id));
    }
    let mut vias: Vec<String> = Vec::new();
    for (via, steps) in &plan.alternatives {
        if !valid_identity(via, 64) {
            return Err(BatchError::InvalidIdentity(via));
        }
        if let Some(folded) = folded_identity(via, 64) {
            if vias.contains(&folded) {
                return Err(BatchError::DuplicateId(via));
            }
            vias.push(folded);
        }
        if steps.len() > MAX_ARGV_STEPS {
            return Err(BatchError::PlanTooLarge(plan.id));
        }
        for tokens in steps {
            if tokens.len() > MAX_ARGV_TOKENS {
                return Err(BatchError::PlanTooLarge(plan.id));
            }
            if tokens.iter().any(|t| t.len() > MAX_ARGV_TOKEN_BYTES) {
                return Err(BatchError::PlanTooLarge(plan.id));
            }
            if tokens.iter().any(|t| !valid_argv_token(t)) {
                return Err(if tokens.iter().any(|t| has_credential_material(t)) {
                    BatchError::CredentialMaterial(plan.id)
                } else {
                    BatchError::InvalidIdentity(plan.id)
                });
            }
            if argv_marker_value_credential(tokens) {
                return Err(BatchError::CredentialMaterial(plan.id));
            }
        }
    }
    Ok(())
}

/// Bounded plan render for Debug: identity, label, via names,
/// and argv shape only — argv values never echo (audit
/// surface), so a credential can never ride a Debug print.
fn plan_debug_render(plan: &BackendPlan) -> String {
    let alternatives = bounded_debug_items(&plan.alternatives, |(via, steps)| {
        format!(
            "{}:{} step(s)",
            bounded_name(via),
            steps.len().min(MAX_ARGV_STEPS + 1)
        )
    });
    format!(
        "BackendPlan {{ id: {:?}, label: {:?}, alternatives: {:?} ({} total), confirmation_required: {} }}",
        bounded_name(plan.id),
        bounded_render(&plan.label, MAX_LABEL_CHARS),
        alternatives,
        plan.alternatives.len(),
        plan.confirmation_required
    )
}

/// One change in a batch: the plan to run, optional inverse
/// for rollback, optional dependency ids, optional read-back
/// expectation key the verifier understands.
#[derive(Clone)]
pub struct ApplyStep {
    pub plan: BackendPlan,
    pub inverse: Option<BackendPlan>,
    pub depends_on: Vec<&'static str>,
    /// Key passed to the verifier after a successful run,
    /// e.g. "volume=60". None = no read-back for this step.
    pub verify_key: Option<String>,
}

impl ApplyStep {
    pub fn new(plan: BackendPlan) -> Self {
        Self {
            plan,
            inverse: None,
            depends_on: Vec::new(),
            verify_key: None,
        }
    }
    pub fn with_inverse(mut self, inverse: BackendPlan) -> Self {
        self.inverse = Some(inverse);
        self
    }
    pub fn depends_on(mut self, ids: &[&'static str]) -> Self {
        // Clone at most one past the budget: an over-budget
        // list still refuses in validation, never truncates
        // into a runnable batch.
        self.depends_on = ids[..ids.len().min(MAX_DEPENDS_ON + 1)].to_vec();
        self
    }
    pub fn verify(mut self, key: impl Into<String>) -> Self {
        // Judge before storing: an invalid/flood/credential
        // key is stored empty so validation refuses it, never
        // sanitized into a different verify identity.
        let key = key.into();
        self.verify_key = Some(if valid_identity(&key, MAX_VERIFY_KEY_CHARS) {
            key
        } else {
            String::new()
        });
        self
    }
    pub fn id(&self) -> &'static str {
        self.plan.id
    }
}

impl std::fmt::Debug for ApplyStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Manual bounded Debug: plan argv values never echo,
        // dependency/verify floods keep head+length+tail-hash.
        f.debug_struct("ApplyStep")
            .field("plan", &plan_debug_render(&self.plan))
            .field("inverse", &self.inverse.as_ref().map(plan_debug_render))
            .field(
                "depends_on",
                &bounded_debug_items(&self.depends_on, |d| bounded_name(d)),
            )
            .field(
                "verify_key",
                &self
                    .verify_key
                    .as_ref()
                    .map(|k| bounded_render(k, MAX_VERIFY_KEY_CHARS)),
            )
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailurePolicy {
    /// Stop at first failure, roll back applied steps.
    RollbackOnFailure,
    /// Stop at first failure, leave applied steps in place.
    StopOnFailure,
    /// Run everything runnable; report each outcome.
    BestEffort,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchOptions {
    pub confirmed: bool,
    pub dry_run: bool,
    pub policy: FailurePolicy,
}

impl Default for BatchOptions {
    fn default() -> Self {
        Self {
            confirmed: false,
            dry_run: false,
            policy: FailurePolicy::RollbackOnFailure,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum StepOutcome {
    Applied {
        via: &'static str,
        verified: bool,
    },
    StoredOnly {
        reason: String,
    },
    /// A multi-leg host surface applied some legs and refused
    /// or failed others; detail lists both, by name.
    Partial {
        detail: String,
    },
    NeedsConfirmation,
    /// Dependency did not apply; step never ran.
    SkippedDependency {
        dependency: &'static str,
    },
    /// Command succeeded but read-back disagreed.
    VerifyFailed {
        detail: String,
    },
    /// Applied, then rolled back after a later failure.
    RolledBack {
        via: &'static str,
    },
    /// Rollback was attempted and itself failed.
    RollbackFailed {
        reason: String,
    },
    /// Dry run: would run (or would be gated) as labelled.
    DryRun {
        gated: bool,
    },
    /// Never reached (earlier failure + stop policy).
    NotRun,
}

impl StepOutcome {
    pub fn applied(&self) -> bool {
        matches!(self, StepOutcome::Applied { .. })
    }
    pub fn is_failure(&self) -> bool {
        matches!(
            self,
            StepOutcome::StoredOnly { .. }
                | StepOutcome::VerifyFailed { .. }
                | StepOutcome::Partial { .. }
                | StepOutcome::RollbackFailed { .. }
        )
    }
    pub fn label(&self) -> String {
        match self {
            StepOutcome::Applied { via, verified } => {
                if *verified {
                    format!("applied via {}, verified", bounded_name(via))
                } else {
                    format!("applied via {}", bounded_name(via))
                }
            }
            StepOutcome::StoredOnly { reason } => {
                format!("stored only ({})", bounded_owned(reason))
            }
            StepOutcome::Partial { detail } => {
                format!("partially applied ({})", bounded_owned(detail))
            }
            StepOutcome::NeedsConfirmation => "needs confirmation".into(),
            StepOutcome::SkippedDependency { dependency } => {
                format!(
                    "skipped (dependency {} did not apply)",
                    bounded_name(dependency)
                )
            }
            StepOutcome::VerifyFailed { detail } => {
                format!("verify failed ({})", bounded_owned(detail))
            }
            StepOutcome::RolledBack { via } => format!("rolled back via {}", bounded_name(via)),
            StepOutcome::RollbackFailed { reason } => {
                format!("rollback failed ({})", bounded_owned(reason))
            }
            StepOutcome::DryRun { gated } => {
                if *gated {
                    "dry run (confirmation required)".into()
                } else {
                    "dry run".into()
                }
            }
            StepOutcome::NotRun => "not run".into(),
        }
    }
    fn journal_code(&self) -> &'static str {
        match self {
            StepOutcome::Applied { .. } => "applied",
            StepOutcome::StoredOnly { .. } => "stored",
            StepOutcome::Partial { .. } => "partial",
            StepOutcome::NeedsConfirmation => "needs-confirmation",
            StepOutcome::SkippedDependency { .. } => "skipped-dependency",
            StepOutcome::VerifyFailed { .. } => "verify-failed",
            StepOutcome::RolledBack { .. } => "rolled-back",
            StepOutcome::RollbackFailed { .. } => "rollback-failed",
            StepOutcome::DryRun { .. } => "dry-run",
            StepOutcome::NotRun => "not-run",
        }
    }
}

impl std::fmt::Debug for StepOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StepOutcome::Applied { via, verified } => f
                .debug_struct("Applied")
                .field("via", &bounded_name(via))
                .field("verified", verified)
                .finish(),
            StepOutcome::StoredOnly { reason } => f
                .debug_struct("StoredOnly")
                .field("reason", &bounded_owned(reason))
                .finish(),
            StepOutcome::Partial { detail } => f
                .debug_struct("Partial")
                .field("detail", &bounded_owned(detail))
                .finish(),
            StepOutcome::NeedsConfirmation => write!(f, "NeedsConfirmation"),
            StepOutcome::SkippedDependency { dependency } => f
                .debug_struct("SkippedDependency")
                .field("dependency", &bounded_name(dependency))
                .finish(),
            StepOutcome::VerifyFailed { detail } => f
                .debug_struct("VerifyFailed")
                .field("detail", &bounded_owned(detail))
                .finish(),
            StepOutcome::RolledBack { via } => f
                .debug_struct("RolledBack")
                .field("via", &bounded_name(via))
                .finish(),
            StepOutcome::RollbackFailed { reason } => f
                .debug_struct("RollbackFailed")
                .field("reason", &bounded_owned(reason))
                .finish(),
            StepOutcome::DryRun { gated } => {
                f.debug_struct("DryRun").field("gated", gated).finish()
            }
            StepOutcome::NotRun => write!(f, "NotRun"),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct StepReport {
    pub id: &'static str,
    pub label: String,
    pub outcome: StepOutcome,
}

impl std::fmt::Debug for StepReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StepReport")
            .field("id", &bounded_name(self.id))
            .field("label", &bounded_render(&self.label, MAX_LABEL_CHARS))
            .field("outcome", &self.outcome)
            .finish()
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct BatchReport {
    /// Reports in execution (topological) order.
    pub steps: Vec<StepReport>,
    pub dry_run: bool,
}

impl std::fmt::Debug for BatchReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BatchReport")
            .field(
                "steps",
                &bounded_debug_items(&self.steps, |s| format!("{s:?}")),
            )
            .field("steps_total", &self.steps.len())
            .field("dry_run", &self.dry_run)
            .finish()
    }
}

impl BatchReport {
    /// Bounded scan window over a forged report vec.
    fn scanned(&self) -> &[StepReport] {
        &self.steps[..self.steps.len().min(MAX_REPORT_SCAN)]
    }
    pub fn applied_count(&self) -> usize {
        self.scanned()
            .iter()
            .filter(|s| s.outcome.applied())
            .count()
    }
    pub fn verified_count(&self) -> usize {
        self.scanned()
            .iter()
            .filter(|s| matches!(s.outcome, StepOutcome::Applied { verified: true, .. }))
            .count()
    }
    pub fn failure_count(&self) -> usize {
        self.scanned()
            .iter()
            .filter(|s| s.outcome.is_failure())
            .count()
    }
    pub fn needs_confirmation(&self) -> Vec<&'static str> {
        let mut out: Vec<&'static str> = Vec::new();
        for s in self.scanned() {
            if s.outcome == StepOutcome::NeedsConfirmation
                && valid_step_id(s.id)
                && !out.contains(&s.id)
            {
                out.push(s.id);
            }
        }
        out
    }
    pub fn all_applied(&self) -> bool {
        // A forged over-budget report never claims all-applied.
        !self.steps.is_empty()
            && self.steps.len() <= MAX_REPORT_SCAN
            && self.steps.iter().all(|s| s.outcome.applied())
    }
    /// One-line honest summary for the Settings status bar.
    pub fn summary(&self) -> String {
        if self.dry_run {
            let gated = self
                .scanned()
                .iter()
                .filter(|s| matches!(s.outcome, StepOutcome::DryRun { gated: true }))
                .count();
            return format!(
                "Dry run: {} change{} planned, {} need confirmation{}",
                self.scanned().len(),
                if self.scanned().len() == 1 { "" } else { "s" },
                gated,
                if self.steps.len() > MAX_REPORT_SCAN {
                    " (report truncated)"
                } else {
                    ""
                }
            );
        }
        let applied = self.applied_count();
        let stored = self
            .scanned()
            .iter()
            .filter(|s| matches!(s.outcome, StepOutcome::StoredOnly { .. }))
            .count();
        let gated = self.needs_confirmation().len();
        let rolled = self
            .scanned()
            .iter()
            .filter(|s| matches!(s.outcome, StepOutcome::RolledBack { .. }))
            .count();
        let verified = self.verified_count();
        let mut parts = vec![if verified > 0 {
            format!("{applied} applied ({verified} verified)")
        } else {
            format!("{applied} applied")
        }];
        if stored > 0 {
            parts.push(format!("{stored} stored only"));
        }
        let partial = self
            .scanned()
            .iter()
            .filter(|s| matches!(s.outcome, StepOutcome::Partial { .. }))
            .count();
        if partial > 0 {
            parts.push(format!("{partial} partially applied"));
        }
        if gated > 0 {
            parts.push(format!("{gated} need confirmation"));
        }
        if rolled > 0 {
            parts.push(format!("{rolled} rolled back"));
        }
        let failed = self
            .failure_count()
            .saturating_sub(stored)
            .saturating_sub(partial);
        if failed > 0 {
            parts.push(format!("{failed} failed"));
        }
        if self.steps.len() > MAX_REPORT_SCAN {
            parts.push("report truncated".into());
        }
        parts.join(", ")
    }
}

/// Validation errors refuse the whole batch before anything
/// runs (a malformed batch must not half-apply).
#[derive(Clone, PartialEq, Eq)]
pub enum BatchError {
    TooManySteps(usize),
    DuplicateId(&'static str),
    UnknownDependency {
        step: &'static str,
        dependency: &'static str,
    },
    DependencyCycle(Vec<&'static str>),
    IdTooLong(&'static str),
    /// Identity with no visible alphanumeric, invisible/
    /// control material, or credential-shaped material.
    InvalidIdentity(&'static str),
    /// Credential-shaped argv refused before execution; the
    /// payload is the step id only, never the credential.
    CredentialMaterial(&'static str),
    /// Alternative/argv/token budget exceeded.
    PlanTooLarge(&'static str),
    TooManyDependencies(&'static str),
}

impl std::fmt::Debug for BatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BatchError::TooManySteps(n) => f.debug_tuple("TooManySteps").field(n).finish(),
            BatchError::DuplicateId(id) => f
                .debug_tuple("DuplicateId")
                .field(&bounded_name(id))
                .finish(),
            BatchError::UnknownDependency { step, dependency } => f
                .debug_struct("UnknownDependency")
                .field("step", &bounded_name(step))
                .field("dependency", &bounded_name(dependency))
                .finish(),
            BatchError::DependencyCycle(ids) => f
                .debug_tuple("DependencyCycle")
                .field(&bounded_debug_items(ids, |id| bounded_name(id)))
                .finish(),
            BatchError::IdTooLong(id) => {
                f.debug_tuple("IdTooLong").field(&bounded_name(id)).finish()
            }
            BatchError::InvalidIdentity(id) => f
                .debug_tuple("InvalidIdentity")
                .field(&bounded_name(id))
                .finish(),
            BatchError::CredentialMaterial(id) => f
                .debug_tuple("CredentialMaterial")
                .field(&bounded_name(id))
                .finish(),
            BatchError::PlanTooLarge(id) => f
                .debug_tuple("PlanTooLarge")
                .field(&bounded_name(id))
                .finish(),
            BatchError::TooManyDependencies(id) => f
                .debug_tuple("TooManyDependencies")
                .field(&bounded_name(id))
                .finish(),
        }
    }
}

impl std::fmt::Display for BatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BatchError::TooManySteps(n) => write!(f, "batch has {n} steps (max {MAX_STEPS})"),
            BatchError::DuplicateId(id) => {
                write!(f, "duplicate step id {}", bounded_name(id))
            }
            BatchError::UnknownDependency { step, dependency } => {
                write!(
                    f,
                    "step {} depends on unknown {}",
                    bounded_name(step),
                    bounded_name(dependency)
                )
            }
            BatchError::DependencyCycle(ids) => {
                write!(
                    f,
                    "dependency cycle among {}",
                    bounded_debug_items(ids, |id| bounded_name(id)).join(", ")
                )
            }
            BatchError::IdTooLong(id) => {
                write!(f, "step id too long: {}", bounded_name(id))
            }
            BatchError::InvalidIdentity(id) => {
                write!(f, "invalid step identity: {}", bounded_name(id))
            }
            BatchError::CredentialMaterial(id) => {
                write!(
                    f,
                    "step {} plan carries credential material; refused",
                    bounded_name(id)
                )
            }
            BatchError::PlanTooLarge(id) => {
                write!(f, "step {} plan exceeds size budgets", bounded_name(id))
            }
            BatchError::TooManyDependencies(id) => {
                write!(
                    f,
                    "step {} has too many dependencies (max {MAX_DEPENDS_ON})",
                    bounded_name(id)
                )
            }
        }
    }
}
impl std::error::Error for BatchError {}

/// Topological order (Kahn, stable by input order). Validates
/// size, duplicate ids, unknown dependencies, and cycles.
pub fn order_steps(steps: &[ApplyStep]) -> Result<Vec<usize>, BatchError> {
    // Judge by length before scanning any step.
    if steps.len() > MAX_STEPS {
        return Err(BatchError::TooManySteps(steps.len()));
    }
    let mut folded_ids: Vec<String> = Vec::with_capacity(steps.len());
    for step in steps {
        if step.id().len() > MAX_ID_CHARS * 4
            || step.id().chars().take(MAX_ID_CHARS + 1).count() > MAX_ID_CHARS
        {
            return Err(BatchError::IdTooLong(step.id()));
        }
        // Identity, plan, and inverse are judged before any
        // execution; a hostile step refuses the whole batch.
        validate_plan(&step.plan)?;
        if let Some(inverse) = &step.inverse {
            validate_plan(inverse)?;
        }
        if let Some(key) = &step.verify_key {
            if !valid_identity(key, MAX_VERIFY_KEY_CHARS) {
                return Err(BatchError::InvalidIdentity(step.id()));
            }
        }
        // Folded duplicates (case/separator/fullwidth/circled/
        // combining/invisible/confusable/accented respellings)
        // refuse in either order, never merge into one step.
        let folded = folded_identity(step.id(), MAX_ID_CHARS)
            .ok_or(BatchError::InvalidIdentity(step.id()))?;
        if folded_ids.contains(&folded) {
            return Err(BatchError::DuplicateId(step.id()));
        }
        folded_ids.push(folded);
        if step.depends_on.len() > MAX_DEPENDS_ON {
            return Err(BatchError::TooManyDependencies(step.id()));
        }
        for dep in &step.depends_on {
            if !valid_step_id(dep) {
                return Err(BatchError::InvalidIdentity(dep));
            }
        }
    }
    // Resolve dependency indices once (bounded, linear in the
    // capped batch), refusing unknown dependencies.
    let mut dep_indices: Vec<Vec<usize>> = Vec::with_capacity(steps.len());
    for step in steps {
        let mut indices = Vec::with_capacity(step.depends_on.len());
        for dep in &step.depends_on {
            match steps.iter().position(|o| o.id() == *dep) {
                Some(pos) => indices.push(pos),
                None => {
                    return Err(BatchError::UnknownDependency {
                        step: step.id(),
                        dependency: dep,
                    })
                }
            }
        }
        dep_indices.push(indices);
    }
    let mut order = Vec::with_capacity(steps.len());
    let mut done = vec![false; steps.len()];
    loop {
        let mut progressed = false;
        for i in 0..steps.len() {
            if done[i] {
                continue;
            }
            if dep_indices[i].iter().all(|&pos| done[pos]) {
                done[i] = true;
                order.push(i);
                progressed = true;
            }
        }
        if order.len() == steps.len() {
            return Ok(order);
        }
        if !progressed {
            let stuck: Vec<&'static str> = steps
                .iter()
                .enumerate()
                .filter(|(i, _)| !done[*i])
                .map(|(_, s)| s.id())
                .collect();
            return Err(BatchError::DependencyCycle(stuck));
        }
    }
}

/// Ids in this batch that will need confirmation, for the
/// single up-front prompt. Empty when already confirmed.
pub fn confirmation_needed(steps: &[ApplyStep], confirmed: bool) -> Vec<&'static str> {
    if confirmed {
        return Vec::new();
    }
    // Bounded scan: an over-budget batch refuses in run_batch
    // before anything executes, so no gated step past the cap
    // can be granted by omission here.
    let mut out: Vec<&'static str> = Vec::new();
    for step in steps.iter().take(MAX_STEPS) {
        if (step.plan.confirmation_required
            || step
                .inverse
                .as_ref()
                .is_some_and(|inv| inv.confirmation_required))
            && valid_step_id(step.id())
            && !out.contains(&step.id())
        {
            out.push(step.id());
        }
    }
    out
}

/// Execute a batch. Verification, in order: a step with an
/// explicit `verify_key` goes to the caller-supplied
/// `verifier` (Ok = matches, Err(detail) = mismatch); a step
/// without one is verified by read-back checks derived from
/// the applied alternative's argv ([`verify_plan`]) through
/// the same runner. Steps whose plan has no derivable
/// read-back apply with `verified: false`.
pub fn run_batch(
    runner: &dyn CommandRunner,
    steps: &[ApplyStep],
    options: BatchOptions,
    verifier: &dyn Fn(&str) -> Result<(), String>,
) -> Result<BatchReport, BatchError> {
    let order = order_steps(steps)?;
    let mut outcomes: Vec<Option<StepOutcome>> = vec![None; steps.len()];
    let mut applied_stack: Vec<usize> = Vec::new();
    let mut stopped = false;

    for &i in &order {
        let step = &steps[i];
        if stopped {
            outcomes[i] = Some(StepOutcome::NotRun);
            continue;
        }
        // Dependency gate: every dependency must have applied
        // (dry-run counts as satisfied for ordering purposes).
        let bad_dep = step.depends_on.iter().find(|dep| {
            let Some(pos) = steps.iter().position(|o| o.id() == **dep) else {
                return true;
            };
            match &outcomes[pos] {
                Some(StepOutcome::Applied { .. }) => false,
                Some(StepOutcome::DryRun { .. }) => false,
                _ => true,
            }
        });
        if let Some(dep) = bad_dep {
            outcomes[i] = Some(StepOutcome::SkippedDependency { dependency: dep });
            if options.policy != FailurePolicy::BestEffort {
                stopped = true;
            }
            continue;
        }
        if options.dry_run {
            outcomes[i] = Some(StepOutcome::DryRun {
                gated: step.plan.confirmation_required && !options.confirmed,
            });
            continue;
        }
        let outcome = match execute_plan(runner, &step.plan, options.confirmed) {
            ApplyOutcome::Applied { via } => {
                // The command ran: record it for rollback
                // before verification, so a verify mismatch
                // (applied, but read-back disagrees) is rolled
                // back like any other failure instead of being
                // left in place while earlier steps revert.
                applied_stack.push(i);
                let verified = match &step.verify_key {
                    Some(key) => match verifier(key) {
                        Ok(()) => true,
                        Err(detail) => {
                            outcomes[i] = Some(StepOutcome::VerifyFailed {
                                detail: bounded_owned(&detail),
                            });
                            if options.policy != FailurePolicy::BestEffort {
                                stopped = true;
                            }
                            continue;
                        }
                    },
                    None => match verify_plan(runner, &step.plan, via) {
                        VerifyOutcome::Verified { .. } => true,
                        VerifyOutcome::Unverifiable { .. } => false,
                        VerifyOutcome::Mismatch { detail } => {
                            outcomes[i] = Some(StepOutcome::VerifyFailed {
                                detail: bounded_owned(&detail),
                            });
                            if options.policy != FailurePolicy::BestEffort {
                                stopped = true;
                            }
                            continue;
                        }
                    },
                };
                StepOutcome::Applied { via, verified }
            }
            ApplyOutcome::StoredOnly { reason } => StepOutcome::StoredOnly {
                reason: bounded_owned(&reason),
            },
            ApplyOutcome::NeedsConfirmation => StepOutcome::NeedsConfirmation,
        };
        let failed = outcome.is_failure();
        outcomes[i] = Some(outcome);
        if failed && options.policy != FailurePolicy::BestEffort {
            stopped = true;
        }
    }

    // Rollback: only when something failed and policy says so.
    // NeedsConfirmation/Skipped alone do not roll back (nothing
    // went wrong; the user simply has not confirmed yet).
    let any_failure = outcomes
        .iter()
        .flatten()
        .any(|o| o.is_failure() && !matches!(o, StepOutcome::StoredOnly { .. }))
        || outcomes
            .iter()
            .flatten()
            .any(|o| matches!(o, StepOutcome::VerifyFailed { .. }));
    let stored_only_failure = outcomes
        .iter()
        .flatten()
        .any(|o| matches!(o, StepOutcome::StoredOnly { .. }));
    if options.policy == FailurePolicy::RollbackOnFailure
        && !options.dry_run
        && (any_failure || stored_only_failure)
    {
        for &i in applied_stack.iter().rev() {
            let Some(inverse) = &steps[i].inverse else {
                continue; // no inverse known: leave, report stays Applied
            };
            match execute_plan(runner, inverse, options.confirmed) {
                ApplyOutcome::Applied { via } => {
                    outcomes[i] = Some(StepOutcome::RolledBack { via });
                }
                ApplyOutcome::StoredOnly { reason } => {
                    outcomes[i] = Some(StepOutcome::RollbackFailed {
                        reason: bounded_owned(&reason),
                    });
                }
                ApplyOutcome::NeedsConfirmation => {
                    outcomes[i] = Some(StepOutcome::RollbackFailed {
                        reason: "inverse plan needs confirmation".into(),
                    });
                }
            }
        }
    }

    Ok(BatchReport {
        steps: order
            .iter()
            .map(|&i| StepReport {
                id: steps[i].id(),
                label: bounded_render(&steps[i].plan.label, MAX_LABEL_CHARS),
                outcome: outcomes[i].clone().unwrap_or(StepOutcome::NotRun),
            })
            .collect(),
        dry_run: options.dry_run,
    })
}

// ---------- read-back verification ----------

/// One re-read of the system after a write: run `argv`,
/// compare its stdout against the value the write claimed.
#[derive(Clone, PartialEq, Eq)]
pub struct ReadBackCheck {
    pub argv: Vec<String>,
    pub expect: ReadBackExpect,
    /// Human label, e.g. "gsettings org.gnome.desktop.session idle-delay".
    pub label: String,
}

impl std::fmt::Debug for ReadBackCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Manual bounded Debug: argv tokens render bounded and
        // credential-redacted, never as a flood echo.
        f.debug_struct("ReadBackCheck")
            .field(
                "argv",
                &bounded_debug_items(&self.argv, |t| bounded_render(t, 64)),
            )
            .field("expect", &self.expect)
            .field("label", &bounded_name(&self.label))
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum ReadBackExpect {
    /// Normalized stdout equals this (quotes / `uint32`
    /// prefixes / whitespace stripped on both sides).
    Exact(String),
    /// Whitespace-collapsed stdout contains this.
    Contains(String),
    /// One whitespace-separated token equals this exactly
    /// (`lpoptions` lists `key=value` tokens; a substring
    /// match would let `sides=one-sided` pass for a longer
    /// value that merely starts the same way).
    Token(String),
    /// Audio volume/mute re-read through the same tool that
    /// wrote it. Percent compares within the tool's
    /// quantization tolerance (hardware mixer steps rarely
    /// land on the exact percent); mute compares exactly.
    /// `None` fields are not checked (a mute-only write does
    /// not claim a volume).
    Volume {
        tool: VolumeTool,
        pct: Option<u8>,
        muted: Option<bool>,
    },
    /// `lpstat -d` names exactly this default destination
    /// (parsed, not substring: `Laser` must not pass when
    /// the default is `LaserJet`).
    DefaultPrinter(String),
    /// `nmcli radio` table: this field (`wifi`/`wwan`, or
    /// `airplane` = wifi off and wwan not on) reads `on`.
    /// Parsed, not substring: the table's `enabled` words
    /// appear in several columns.
    NmcliRadio { field: &'static str, on: bool },
    /// `rfkill list`: `kind` (`wlan`/`bluetooth`/`all`)
    /// soft-block state equals `blocked`. `all` requires
    /// every listed device to agree.
    Rfkill { kind: &'static str, blocked: bool },
    /// `xrandr --query`: `output`'s current (`*`) mode is
    /// `mode`. A merely-advertised mode does not pass.
    DisplayMode { output: String, mode: String },
    /// `powercfg /QUERY`: the AC (or DC) index line reads
    /// exactly this value. Parsed per side (proof32): a
    /// substring match let swapped AC/DC values verify each
    /// other and an AC write verify off the DC line.
    PowerCfgIndex { ac: Option<u32>, dc: Option<u32> },
}

impl std::fmt::Debug for ReadBackExpect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadBackExpect::Exact(v) => f.debug_tuple("Exact").field(&bounded_owned(v)).finish(),
            ReadBackExpect::Contains(v) => {
                f.debug_tuple("Contains").field(&bounded_owned(v)).finish()
            }
            ReadBackExpect::Token(v) => f.debug_tuple("Token").field(&bounded_owned(v)).finish(),
            ReadBackExpect::Volume { tool, pct, muted } => f
                .debug_struct("Volume")
                .field("tool", tool)
                .field("pct", pct)
                .field("muted", muted)
                .finish(),
            ReadBackExpect::DefaultPrinter(v) => f
                .debug_tuple("DefaultPrinter")
                .field(&bounded_owned(v))
                .finish(),
            ReadBackExpect::NmcliRadio { field, on } => f
                .debug_struct("NmcliRadio")
                .field("field", &bounded_name(field))
                .field("on", on)
                .finish(),
            ReadBackExpect::Rfkill { kind, blocked } => f
                .debug_struct("Rfkill")
                .field("kind", &bounded_name(kind))
                .field("blocked", blocked)
                .finish(),
            ReadBackExpect::DisplayMode { output, mode } => f
                .debug_struct("DisplayMode")
                .field("output", &bounded_owned(output))
                .field("mode", &bounded_owned(mode))
                .finish(),
            ReadBackExpect::PowerCfgIndex { ac, dc } => f
                .debug_struct("PowerCfgIndex")
                .field("ac", ac)
                .field("dc", dc)
                .finish(),
        }
    }
}

/// Which audio tool's query output a volume read-back parses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeTool {
    Wpctl,
    PactlVolume,
    PactlMute,
    Amixer,
    Osascript,
    /// Windows CoreAudio get script prints `<pct> <True|False>`.
    WinPowerShell,
}

impl VolumeTool {
    /// Percent tolerance for the re-read. PipeWire/CoreAudio
    /// report the set value back near-exactly; PulseAudio
    /// raw steps and ALSA hardware steps quantize coarsely.
    fn pct_tolerance(self) -> i32 {
        match self {
            VolumeTool::Wpctl | VolumeTool::Osascript | VolumeTool::WinPowerShell => 1,
            VolumeTool::PactlVolume | VolumeTool::PactlMute | VolumeTool::Amixer => 2,
        }
    }
}

/// Parse a written volume argument: `60%` (wpctl/pactl/
/// amixer plans) or a bare fraction `0.60` (wpctl also
/// accepts it). Anything else (relative `5%+`, dB) is not
/// an absolute claim and derives no check.
fn parse_written_pct(text: &str) -> Option<u8> {
    // Strict numeric shape, judged by length before parsing:
    // `60%` digits, or a bare decimal fraction. Signs,
    // exponents, NaN/inf spellings, and floods derive no check.
    if text.is_empty() || text.len() > 16 {
        return None;
    }
    if let Some(pct) = text.strip_suffix('%') {
        // Out-of-range claims derive no check: clamping 150%
        // to 100 would verify a write that never claimed 100.
        if pct.is_empty() || !pct.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return pct
            .parse::<u32>()
            .ok()
            .filter(|v| *v <= 100)
            .map(|v| v as u8);
    }
    let (whole, frac) = text.split_once('.')?;
    if whole.is_empty()
        || frac.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let value: f64 = text.parse().ok()?;
    if (0.0..=1.0).contains(&value) {
        Some((value * 100.0).round() as u8)
    } else {
        None
    }
}

/// Strict unsigned decimal within `max`, length judged first.
fn parse_strict_u32(text: &str, max: u32) -> Option<u32> {
    if text.is_empty() || text.len() > 10 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u32>().ok().filter(|v| *v <= max)
}

/// Read-back stdout judged before any scan/clone: oversized
/// output or invisible/control material (beyond the ASCII
/// whitespace stock tools print) never verifies.
fn stdout_judgeable(stdout: &str) -> bool {
    stdout.len() <= MAX_READBACK_STDOUT_BYTES
        && !stdout
            .chars()
            .any(|c| is_invisible_char(c) || (c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
}

fn parse_written_mute(text: &str) -> Option<bool> {
    match text {
        "1" | "true" | "yes" | "on" | "mute" => Some(true),
        "0" | "false" | "no" | "off" | "unmute" => Some(false),
        _ => None,
    }
}

/// Does one audio query output agree with the written
/// volume/mute? Unparseable output never agrees.
fn volume_matches(tool: VolumeTool, pct: Option<u8>, muted: Option<bool>, stdout: &str) -> bool {
    if !stdout_judgeable(stdout) {
        return false;
    }
    use crate::settings_backends as backends;
    let (got_pct, got_muted): (Option<u8>, Option<bool>) = match tool {
        VolumeTool::Wpctl => match backends::parse_wpctl_volume(stdout) {
            Some((p, m)) => (Some(p), Some(m)),
            None => (None, None),
        },
        VolumeTool::PactlVolume => {
            // Every channel must agree (proof31): the first
            // in-range % must not hide a contradictory channel,
            // and a malformed/out-of-range % poisons the read.
            let mut pct: Option<u8> = None;
            let mut bad = false;
            for t in stdout.split_whitespace() {
                let Some(v) = t.strip_suffix('%') else {
                    continue;
                };
                match v.parse::<i64>() {
                    Ok(n) if (0..=100).contains(&n) => match pct {
                        None => pct = Some(n as u8),
                        Some(prev) if prev == n as u8 => {}
                        Some(_) => bad = true,
                    },
                    _ => bad = true,
                }
            }
            (if bad { None } else { pct }, None)
        }
        VolumeTool::PactlMute => {
            let lower = stdout.to_ascii_lowercase();
            // Contradictory mute lines are unknown (proof31),
            // never resolved in favour of "yes".
            let m = match (lower.contains("mute: yes"), lower.contains("mute: no")) {
                (true, false) => Some(true),
                (false, true) => Some(false),
                _ => None,
            };
            (None, m)
        }
        VolumeTool::Amixer => match backends::parse_amixer_volume(stdout) {
            Some((p, m)) => (Some(p), Some(m)),
            None => (None, None),
        },
        VolumeTool::Osascript => {
            match crate::settings_backends_platform::parse_osascript_volume(stdout) {
                Some((p, m)) => (Some(p), Some(m)),
                None => (None, None),
            }
        }
        VolumeTool::WinPowerShell => {
            match crate::settings_backends_platform::parse_win_volume(stdout) {
                Some((p, m)) => (Some(p), Some(m)),
                None => (None, None),
            }
        }
    };
    if let Some(want) = pct {
        match got_pct {
            Some(got) if (i32::from(got) - i32::from(want)).abs() <= tool.pct_tolerance() => {}
            _ => return false,
        }
    }
    if let Some(want) = muted {
        if got_muted != Some(want) {
            return false;
        }
    }
    pct.is_some() || muted.is_some()
}

/// `lpstat -d` output -> default destination name.
/// `system default destination: NAME`, or `no system
/// default destination` (None). Locale variants that do
/// not parse return None, which never matches a claim.
fn parse_lpstat_default(stdout: &str) -> Option<String> {
    if !stdout_judgeable(stdout) {
        return None;
    }
    for line in stdout.lines() {
        if let Some((_, name)) = line.split_once("default destination:") {
            let name = name.trim();
            if !name.is_empty() && name.len() <= 256 && has_visible_alphanumeric(name) {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// Read-back checks for one `lpoptions` write argv, or
/// None when the argv is not a form we can verify:
/// - `lpoptions -d NAME` -> `lpstat -d` names NAME.
/// - `lpoptions [-p PR] -o k=v [-o k2=v2]` -> the
///   `lpoptions [-p PR]` listing carries each `k=v` token.
fn lpoptions_checks(a: &[&str]) -> Option<Vec<ReadBackCheck>> {
    if a.first() != Some(&"lpoptions") || a.len() > MAX_ARGV_TOKENS {
        return None;
    }
    if let ["lpoptions", "-d", name] = a {
        if name.starts_with('-') || !valid_identity(name, 128) {
            return None;
        }
        return Some(vec![ReadBackCheck {
            argv: argv(&["lpstat", "-d"]),
            expect: ReadBackExpect::DefaultPrinter((*name).into()),
            label: format!("lpstat default printer {name}"),
        }]);
    }
    let mut printer: Option<&str> = None;
    let mut options: Vec<&str> = Vec::new();
    let mut i = 1;
    while i < a.len() {
        match a[i] {
            "-p" => {
                let name = *a.get(i + 1)?;
                if printer.is_some() || !valid_identity(name, 128) {
                    return None;
                }
                printer = Some(name);
                i += 2;
            }
            "-o" => {
                let opt = *a.get(i + 1)?;
                // Only key=value claims are verifiable; a
                // bare boolean option lists differently. The
                // key is an identity, the value bounded and
                // credential-free.
                let (key, value) = opt.split_once('=')?;
                if !valid_identity(key, 64)
                    || value.is_empty()
                    || value.len() > 128
                    || has_credential_material(opt)
                    || options.len() >= 32
                {
                    return None;
                }
                options.push(opt);
                i += 2;
            }
            _ => return None,
        }
    }
    if options.is_empty() {
        return None;
    }
    let mut query = vec!["lpoptions".to_string()];
    if let Some(pr) = printer {
        query.push("-p".into());
        query.push(pr.into());
    }
    Some(
        options
            .iter()
            .map(|opt| ReadBackCheck {
                argv: query.clone(),
                expect: ReadBackExpect::Token((*opt).into()),
                label: format!("lpoptions {opt}"),
            })
            .collect(),
    )
}

/// Read-back check for one `osascript` volume write:
/// `-e 'set volume output volume N'` and/or
/// `-e 'set volume output muted true|false'`, verified by
/// `get volume settings`. Any other script in the argv
/// makes the whole step unverifiable (we do not verify a
/// claim we only partly understood).
fn osascript_volume_check(a: &[&str]) -> Option<ReadBackCheck> {
    if a.first() != Some(&"osascript") || a.len() > 9 {
        return None;
    }
    let mut pct = None;
    let mut muted = None;
    let mut i = 1;
    while i < a.len() {
        if a[i] != "-e" {
            return None;
        }
        let script = a.get(i + 1)?.trim();
        if let Some(v) = script.strip_prefix("set volume output volume ") {
            if pct.is_some() {
                return None;
            }
            pct = Some(parse_strict_u32(v.trim(), 100)? as u8);
        } else if let Some(v) = script.strip_prefix("set volume output muted ") {
            if muted.is_some() {
                return None;
            }
            muted = Some(parse_written_mute(v.trim())?);
        } else {
            return None;
        }
        i += 2;
    }
    if pct.is_none() && muted.is_none() {
        return None;
    }
    Some(ReadBackCheck {
        argv: argv(&["osascript", "-e", "get volume settings"]),
        expect: ReadBackExpect::Volume {
            tool: VolumeTool::Osascript,
            pct,
            muted,
        },
        label: "osascript output volume".into(),
    })
}

#[derive(Clone, PartialEq, Eq)]
pub enum VerifyOutcome {
    Verified {
        checks: usize,
    },
    /// No read-back derivable for this plan; applied claim
    /// stands unverified and the UI must not say "verified".
    Unverifiable {
        reason: String,
    },
    Mismatch {
        detail: String,
    },
}

impl std::fmt::Debug for VerifyOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerifyOutcome::Verified { checks } => {
                f.debug_struct("Verified").field("checks", checks).finish()
            }
            VerifyOutcome::Unverifiable { reason } => f
                .debug_struct("Unverifiable")
                .field("reason", &bounded_owned(reason))
                .finish(),
            VerifyOutcome::Mismatch { detail } => f
                .debug_struct("Mismatch")
                .field("detail", &bounded_owned(detail))
                .finish(),
        }
    }
}

fn argv(parts: &[&str]) -> Vec<String> {
    foundation::text::argv_strings(parts)
}

/// Normalize a tool's printed scalar for comparison:
/// `uint32 600` -> `600`, `'value'` -> `value`,
/// `true`/`false` stay, surrounding whitespace gone.
pub fn normalize_scalar(text: &str) -> String {
    // Judge before clone: flood or invisible/control material
    // renders bounded and can never compare equal to a benign
    // expectation (never sanitized into a matching value).
    if text.len() > 4096
        || text
            .chars()
            .any(|c| is_invisible_char(c) || (c.is_control() && !c.is_ascii_whitespace()))
    {
        return bounded_render(text, 128);
    }
    let mut t = text.trim_matches(|c: char| c.is_ascii_whitespace());
    for prefix in ["uint32 ", "int32 ", "uint64 ", "int64 ", "double "] {
        if let Some(rest) = t.strip_prefix(prefix) {
            t = rest.trim_matches(|c: char| c.is_ascii_whitespace());
            break;
        }
    }
    let t = t
        .strip_prefix('\'')
        .and_then(|r| r.strip_suffix('\''))
        .unwrap_or(t);
    t.trim_matches(|c: char| c.is_ascii_whitespace())
        .to_string()
}

/// Substring match on token boundaries (proof31): a numeric
/// or identifier prefix collision ("sleep 1" inside
/// "sleep 10", "Off: 6" inside "Off: 60") never verifies.
/// A boundary is only required on a side where the needle
/// itself ends in an identifier character.
fn contains_bounded(hay: &str, want: &str) -> bool {
    if want.is_empty()
        || want.len() > 4096
        || hay.len() > MAX_READBACK_STDOUT_BYTES
        || has_forbidden_text_char(want)
    {
        return false;
    }
    let ident = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-');
    let need_before = want.chars().next().is_some_and(ident);
    let need_after = want.chars().last().is_some_and(ident);
    hay.match_indices(want).any(|(i, _)| {
        let before_ok = !need_before || hay[..i].chars().last().is_none_or(|c| !ident(c));
        let after_ok = !need_after
            || hay[i + want.len()..]
                .chars()
                .next()
                .is_none_or(|c| !ident(c));
        before_ok && after_ok
    })
}

fn collapse_ws(text: &str) -> String {
    // ASCII whitespace only: a Unicode/invisible separator must
    // not collapse into a matching space. Oversized text
    // renders bounded instead of cloning whole.
    if text.len() > MAX_READBACK_STDOUT_BYTES {
        return bounded_render(text, 128);
    }
    text.split_ascii_whitespace().collect::<Vec<_>>().join(" ")
}

fn nmcli_radio_matches(field: &str, on: bool, stdout: &str) -> bool {
    if !stdout_judgeable(stdout) {
        return false;
    }
    let st = crate::settings_backends::parse_nmcli_radio(stdout);
    let got = match field {
        "wifi" => st.wifi,
        "wwan" => st.wwan,
        "airplane" => st.airplane,
        _ => None,
    };
    got == Some(on)
}

fn rfkill_matches(kind: &str, blocked: bool, stdout: &str) -> bool {
    if !stdout_judgeable(stdout) {
        return false;
    }
    // Parse every block: `all` must hold for each device,
    // a named kind for its first device of that kind. Only
    // exact yes/no are definite (proof31): garbage or
    // contradictory Soft/Hard lines never verify, and a
    // hard-blocked device never verifies an unblock.
    // State codes: 0 missing, 1 yes, 2 no, 3 invalid/contra.
    let mut blocks: Vec<(&str, u8, u8)> = Vec::new();
    let mut cur: Option<(&str, u8, u8)> = None;
    let note = |state: &mut u8, v: &str| {
        let code = match v.trim() {
            "yes" => 1,
            "no" => 2,
            _ => 3,
        };
        *state = if *state == 0 || *state == code {
            code
        } else {
            3
        };
    };
    for line in stdout.lines() {
        let l = line.trim();
        let header = if l.contains(": wlan") || l.ends_with("Wireless LAN") {
            Some("wlan")
        } else if l.contains(": bluetooth") || l.ends_with("Bluetooth") {
            Some("bluetooth")
        } else if l.contains(':') && !l.starts_with("Soft") && !l.starts_with("Hard") {
            Some("other")
        } else {
            None
        };
        if let Some(h) = header {
            if blocks.len() > 256 {
                return false;
            }
            if let Some(b) = cur.take() {
                blocks.push(b);
            }
            cur = Some((h, 0, 0));
        } else if let Some(v) = l.strip_prefix("Soft blocked:") {
            if let Some((_, soft, _)) = &mut cur {
                note(soft, v);
            }
        } else if let Some(v) = l.strip_prefix("Hard blocked:") {
            if let Some((_, _, hard)) = &mut cur {
                note(hard, v);
            }
        }
    }
    if let Some(b) = cur.take() {
        blocks.push(b);
    }
    let ok = |soft: u8, hard: u8| {
        // Soft must be definite and match; hard must not be
        // garbage, and must be "no"/absent to verify unblock.
        soft == if blocked { 1 } else { 2 } && hard != 3 && (blocked || hard != 1)
    };
    if kind == "all" {
        !blocks.is_empty() && blocks.iter().all(|(_, s, h)| ok(*s, *h))
    } else {
        blocks
            .iter()
            .find(|(k, _, _)| *k == kind)
            .is_some_and(|(_, s, h)| ok(*s, *h))
    }
}

/// Current mode of `output` in `xrandr --query`: the mode
/// line carrying `*` inside that output's block.
fn xrandr_current_mode_is(output: &str, mode: &str, stdout: &str) -> bool {
    if !stdout_judgeable(stdout) || !valid_identity(output, 64) || !valid_identity(mode, 64) {
        return false;
    }
    // Exactly one starred rate token in the output's block,
    // on the claimed mode (proof32): two starred modes are
    // contradictory, and a star glued to a garbage token is
    // not a current-mode marker.
    let mut in_output = false;
    let mut starred: Vec<&str> = Vec::new();
    for line in stdout.lines() {
        if !line.starts_with(char::is_whitespace) {
            in_output = line.split_whitespace().next() == Some(output);
            continue;
        }
        if !in_output {
            continue;
        }
        let mut fields = line.split_whitespace();
        let Some(line_mode) = fields.next() else {
            continue;
        };
        for token in fields {
            if !token.contains('*') {
                continue;
            }
            let rate = token.strip_suffix('+').unwrap_or(token);
            let Some(rate) = rate.strip_suffix('*') else {
                return false;
            };
            let valid_rate = !rate.is_empty()
                && rate.split_once('.').map_or(
                    rate.bytes().all(|b| b.is_ascii_digit()),
                    |(a, b)| {
                        !a.is_empty()
                            && !b.is_empty()
                            && a.bytes().all(|c| c.is_ascii_digit())
                            && b.bytes().all(|c| c.is_ascii_digit())
                    },
                );
            if !valid_rate {
                return false;
            }
            starred.push(line_mode);
        }
    }
    starred == [mode]
}

/// `powercfg /QUERY` index for one side (proof32): the
/// `Current AC/DC Power Setting Index: 0x…` line for the
/// written side must read exactly `value`; a missing,
/// malformed, or contradictory line for that side never
/// verifies, and the other side's line is never consulted.
fn powercfg_index_matches(ac: Option<u32>, dc: Option<u32>, stdout: &str) -> bool {
    // Every written side must match its own line.
    [(true, ac), (false, dc)]
        .into_iter()
        .all(|(is_ac, want)| want.is_none_or(|v| powercfg_side_matches(is_ac, v, stdout)))
}

fn powercfg_side_matches(ac: bool, value: u32, stdout: &str) -> bool {
    if !stdout_judgeable(stdout) {
        return false;
    }
    let prefix = if ac {
        "Current AC Power Setting Index:"
    } else {
        "Current DC Power Setting Index:"
    };
    let mut seen: Option<u32> = None;
    for line in stdout.lines() {
        let Some(rest) = line.trim().strip_prefix(prefix) else {
            continue;
        };
        let token = rest.trim();
        let parsed = token
            .strip_prefix("0x")
            .filter(|h| !h.is_empty() && h.len() <= 8 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            .and_then(|h| u32::from_str_radix(h, 16).ok());
        match (seen, parsed) {
            (_, None) => return false,
            (Some(prev), Some(v)) if prev != v => return false,
            (_, Some(v)) => seen = Some(v),
        }
    }
    seen == Some(value)
}

/// Read-back for one fixed-template PowerShell write.
/// Only the exact templates Crabby itself plans derive a
/// check (volume Set, WmiSetBrightness, Set-Culture);
/// any other script is unverifiable, never guessed at.
fn powershell_check(a: &[&str]) -> Option<ReadBackCheck> {
    use crate::settings_backends_platform as pb;
    if a.first() != Some(&"powershell") || a.len() > MAX_ARGV_TOKENS {
        return None;
    }
    let script = *a.last()?;
    if script.len() > MAX_ARGV_TOKEN_BYTES || has_credential_material(script) {
        return None;
    }
    // Exactly one template claim per script: a second,
    // contradictory claim derives nothing.
    let claims = script.matches("[CrabbyAudio]::Set(").count()
        + script.matches("WmiSetBrightness").count()
        + script.matches("Set-Culture -CultureInfo ").count();
    if claims != 1 {
        return None;
    }
    if let Some(rest) = script.split("[CrabbyAudio]::Set(").nth(1) {
        // Exact fixed-template shape `60 / 100.0, $true)`.
        let (pct_text, mute_text) = rest.split_once(" / 100.0, $")?;
        let pct = parse_strict_u32(pct_text.trim(), 100)? as u8;
        let muted = if mute_text.starts_with("true)") {
            true
        } else if mute_text.starts_with("false)") {
            false
        } else {
            return None;
        };
        return Some(ReadBackCheck {
            argv: pb::win_volume_get_argv(),
            expect: ReadBackExpect::Volume {
                tool: VolumeTool::WinPowerShell,
                pct: Some(pct),
                muted: Some(muted),
            },
            label: "powershell CoreAudio volume".into(),
        });
    }
    if script.contains("WmiSetBrightness") {
        let pct_text = script
            .split("Brightness=")
            .nth(1)?
            .trim_end_matches(['}', ' ']);
        let pct = parse_strict_u32(pct_text, 100)? as u8;
        return Some(ReadBackCheck {
            argv: pb::win_brightness_get_argv(),
            expect: ReadBackExpect::Exact(pct.to_string()),
            label: "powershell WMI brightness".into(),
        });
    }
    if let Some(tag) = script.split("Set-Culture -CultureInfo ").nth(1) {
        let tag = tag.trim();
        if !pb::valid_locale_tag(tag) {
            return None;
        }
        return Some(ReadBackCheck {
            argv: pb::win_culture_get_argv(),
            expect: ReadBackExpect::Exact(tag.into()),
            label: "powershell Get-Culture".into(),
        });
    }
    None
}

/// Derive read-back checks from the argv steps of the
/// alternative that actually applied (`via`). Only stock
/// tools with a trustworthy query form derive checks;
/// anything else yields no check for that step (the step
/// then applies unverified, honestly). Derivation is pure
/// so every mapping is unit-tested without hardware.
pub fn read_back_checks(plan: &BackendPlan, via: &str) -> Vec<ReadBackCheck> {
    // Judge before scan/clone: forged alternative floods,
    // duplicate folded via names, or an invalid via identity
    // derive nothing (unverifiable, never a guessed check).
    if plan.alternatives.len() > MAX_ALTERNATIVES || !valid_identity(via, 64) {
        return Vec::new();
    }
    let mut vias: Vec<String> = Vec::new();
    for (name, _) in &plan.alternatives {
        if !valid_identity(name, 64) {
            return Vec::new();
        }
        if let Some(folded) = folded_identity(name, 64) {
            if vias.contains(&folded) {
                return Vec::new();
            }
            vias.push(folded);
        }
    }
    let Some((_, steps)) = plan.alternatives.iter().find(|(name, _)| *name == via) else {
        return Vec::new();
    };
    if steps.len() > MAX_ARGV_STEPS {
        return Vec::new();
    }
    let mut checks = Vec::new();
    for step in steps {
        // A hostile/flood/credential argv leg poisons the
        // whole derivation: verifying the benign legs must not
        // upgrade the step to verified.
        if step.len() > MAX_ARGV_TOKENS
            || step.iter().any(|t| !valid_argv_token(t))
            || argv_marker_value_credential(step)
        {
            return Vec::new();
        }
        let a: Vec<&str> = step.iter().map(|s| s.as_str()).collect();
        // lpoptions option writes derive one check per
        // option; everything else derives at most one.
        if let Some(multi) = lpoptions_checks(&a) {
            for check in multi {
                if !checks.contains(&check) {
                    checks.push(check);
                }
            }
            continue;
        }
        let check = match a.as_slice() {
            ["gsettings", "set", schema, key, value]
                if valid_identity(schema, 128) && valid_identity(key, 128) =>
            {
                Some(ReadBackCheck {
                    argv: argv(&["gsettings", "get", schema, key]),
                    expect: ReadBackExpect::Exact(normalize_scalar(value)),
                    label: format!("gsettings {schema} {key}"),
                })
            }
            ["defaults", "write", domain, key, "-bool", value]
                if valid_identity(domain, 128) && valid_identity(key, 128) =>
            {
                let printed = match *value {
                    "true" | "yes" | "1" => "1",
                    "false" | "no" | "0" => "0",
                    _ => return Vec::new(),
                };
                Some(ReadBackCheck {
                    argv: argv(&["defaults", "read", domain, key]),
                    // `defaults read` prints booleans as 1/0.
                    expect: ReadBackExpect::Exact(printed.into()),
                    label: format!("defaults {domain} {key}"),
                })
            }
            ["defaults", "write", domain, key, kind @ ("-int" | "-float" | "-string"), value]
                if valid_identity(domain, 128)
                    && valid_identity(key, 128)
                    && match *kind {
                        "-int" => {
                            value.len() <= 20
                                && value
                                    .strip_prefix('-')
                                    .unwrap_or(value)
                                    .bytes()
                                    .all(|b| b.is_ascii_digit())
                                && value.bytes().any(|b| b.is_ascii_digit())
                        }
                        "-float" => {
                            value.len() <= 32 && value.parse::<f64>().is_ok_and(|v| v.is_finite())
                        }
                        _ => true,
                    } =>
            {
                Some(ReadBackCheck {
                    argv: argv(&["defaults", "read", domain, key]),
                    expect: ReadBackExpect::Exact(normalize_scalar(value)),
                    label: format!("defaults {domain} {key}"),
                })
            }
            ["defaults", "write", domain, key, value]
                if valid_identity(domain, 128) && valid_identity(key, 128) =>
            {
                Some(ReadBackCheck {
                    argv: argv(&["defaults", "read", domain, key]),
                    expect: ReadBackExpect::Exact(normalize_scalar(value)),
                    label: format!("defaults {domain} {key}"),
                })
            }
            ["powerprofilesctl", "set", profile]
                if matches!(*profile, "performance" | "balanced" | "power-saver") =>
            {
                Some(ReadBackCheck {
                    argv: argv(&["powerprofilesctl", "get"]),
                    expect: ReadBackExpect::Exact((*profile).into()),
                    label: "powerprofilesctl profile".into(),
                })
            }
            ["bluetoothctl", "discoverable", state] if matches!(*state, "on" | "off") => {
                Some(ReadBackCheck {
                    argv: argv(&["bluetoothctl", "show"]),
                    expect: ReadBackExpect::Contains(
                        if *state == "on" {
                            "Discoverable: yes"
                        } else {
                            "Discoverable: no"
                        }
                        .into(),
                    ),
                    label: "bluetoothctl discoverable".into(),
                })
            }
            ["blueutil", "--discoverable", state] if matches!(*state, "1" | "0") => {
                Some(ReadBackCheck {
                    argv: argv(&["blueutil", "--discoverable"]),
                    expect: ReadBackExpect::Exact((*state).into()),
                    label: "blueutil discoverable".into(),
                })
            }
            ["nmcli", "connection", "modify", conn, "connection.metered", value]
                if valid_identity(conn, 128) && matches!(*value, "yes" | "no" | "unknown") =>
            {
                Some(ReadBackCheck {
                    argv: argv(&[
                        "nmcli",
                        "-g",
                        "connection.metered",
                        "connection",
                        "show",
                        conn,
                    ]),
                    expect: ReadBackExpect::Exact((*value).into()),
                    label: format!("nmcli {conn} connection.metered"),
                })
            }
            ["localectl", "set-x11-keymap", layout] if valid_identity(layout, 64) => {
                Some(ReadBackCheck {
                    argv: argv(&["localectl", "status"]),
                    expect: ReadBackExpect::Contains(format!("X11 Layout: {layout}")),
                    label: "localectl X11 layout".into(),
                })
            }
            ["localectl", "set-locale", locale] if valid_identity(locale, 64) => {
                Some(ReadBackCheck {
                    argv: argv(&["localectl", "status"]),
                    // Plan argv is `LANG=en_US.UTF-8`; status
                    // prints `System Locale: LANG=en_US.UTF-8`.
                    expect: ReadBackExpect::Contains(format!("System Locale: {locale}")),
                    label: "localectl locale".into(),
                })
            }
            ["xset", "dpms", standby, suspend, off]
                if parse_strict_u32(standby, 86_400).is_some()
                    && parse_strict_u32(suspend, 86_400).is_some()
                    && parse_strict_u32(off, 86_400).is_some() =>
            {
                Some(ReadBackCheck {
                    argv: argv(&["xset", "q"]),
                    // `xset q` prints "Standby: 0 Suspend: 0 Off: N"
                    // (whitespace-collapsed before comparing).
                    expect: ReadBackExpect::Contains(format!("Off: {off}")),
                    label: "xset dpms off timeout".into(),
                })
            }
            ["pmset", "-a", key @ ("sleep" | "displaysleep" | "lowpowermode"), value]
                if parse_strict_u32(value, 10_080).is_some() =>
            {
                Some(ReadBackCheck {
                    argv: argv(&["pmset", "-g"]),
                    expect: ReadBackExpect::Contains(format!("{key} {value}")),
                    label: format!("pmset {key}"),
                })
            }
            ["wpctl", "set-volume", sink, volume] if valid_identity(sink, 128) => {
                parse_written_pct(volume).map(|pct| ReadBackCheck {
                    argv: argv(&["wpctl", "get-volume", sink]),
                    expect: ReadBackExpect::Volume {
                        tool: VolumeTool::Wpctl,
                        pct: Some(pct),
                        muted: None,
                    },
                    label: format!("wpctl volume {sink}"),
                })
            }
            ["wpctl", "set-mute", sink, state] if valid_identity(sink, 128) => {
                parse_written_mute(state).map(|muted| ReadBackCheck {
                    argv: argv(&["wpctl", "get-volume", sink]),
                    expect: ReadBackExpect::Volume {
                        tool: VolumeTool::Wpctl,
                        pct: None,
                        muted: Some(muted),
                    },
                    label: format!("wpctl mute {sink}"),
                })
            }
            ["pactl", "set-sink-volume", sink, volume] if valid_identity(sink, 128) => {
                parse_written_pct(volume).map(|pct| ReadBackCheck {
                    argv: argv(&["pactl", "get-sink-volume", sink]),
                    expect: ReadBackExpect::Volume {
                        tool: VolumeTool::PactlVolume,
                        pct: Some(pct),
                        muted: None,
                    },
                    label: format!("pactl volume {sink}"),
                })
            }
            ["pactl", "set-sink-mute", sink, state] if valid_identity(sink, 128) => {
                parse_written_mute(state).map(|muted| ReadBackCheck {
                    argv: argv(&["pactl", "get-sink-mute", sink]),
                    expect: ReadBackExpect::Volume {
                        tool: VolumeTool::PactlMute,
                        pct: None,
                        muted: Some(muted),
                    },
                    label: format!("pactl mute {sink}"),
                })
            }
            ["amixer", "sset", control, volume] if valid_identity(control, 128) => {
                parse_written_pct(volume).map(|pct| ReadBackCheck {
                    argv: argv(&["amixer", "sget", control]),
                    expect: ReadBackExpect::Volume {
                        tool: VolumeTool::Amixer,
                        pct: Some(pct),
                        muted: None,
                    },
                    label: format!("amixer volume {control}"),
                })
            }
            ["amixer", "sset", control, volume, state] if valid_identity(control, 128) => {
                match (parse_written_pct(volume), parse_written_mute(state)) {
                    (Some(pct), Some(muted)) => Some(ReadBackCheck {
                        argv: argv(&["amixer", "sget", control]),
                        expect: ReadBackExpect::Volume {
                            tool: VolumeTool::Amixer,
                            pct: Some(pct),
                            muted: Some(muted),
                        },
                        label: format!("amixer volume {control}"),
                    }),
                    _ => None,
                }
            }
            ["osascript", ..] => osascript_volume_check(&a),
            ["powercfg", verb @ ("/SETACVALUEINDEX" | "/SETDCVALUEINDEX"), scheme, sub, setting, value] =>
            {
                parse_strict_u32(value, u32::MAX).map(|v| ReadBackCheck {
                    argv: argv(&["powercfg", "/QUERY", scheme, sub, setting]),
                    // Query prints "Current AC Power Setting
                    // Index: 0x00000001" (and the DC twin);
                    // only the written side's line counts.
                    expect: ReadBackExpect::PowerCfgIndex {
                        ac: (*verb == "/SETACVALUEINDEX").then_some(v),
                        dc: (*verb == "/SETDCVALUEINDEX").then_some(v),
                    },
                    label: format!("powercfg {setting}"),
                })
            }
            ["nmcli", "radio", field @ ("wifi" | "bluetooth"), state]
                if matches!(*state, "on" | "off") =>
            {
                // nmcli has no bluetooth column in `nmcli
                // radio` on older versions; wifi is parsed,
                // bluetooth derives no check (honest).
                if *field == "wifi" {
                    Some(ReadBackCheck {
                        argv: argv(&["nmcli", "radio"]),
                        expect: ReadBackExpect::NmcliRadio {
                            field: "wifi",
                            on: *state == "on",
                        },
                        label: "nmcli radio wifi".into(),
                    })
                } else {
                    None
                }
            }
            ["nmcli", "radio", "all", state] if matches!(*state, "on" | "off") => {
                Some(ReadBackCheck {
                    argv: argv(&["nmcli", "radio"]),
                    expect: ReadBackExpect::NmcliRadio {
                        field: "airplane",
                        // Airplane on = radios off.
                        on: *state == "off",
                    },
                    label: "nmcli radio airplane".into(),
                })
            }
            ["rfkill", action @ ("block" | "unblock"), kind @ ("wlan" | "bluetooth" | "all")] => {
                Some(ReadBackCheck {
                    argv: argv(&["rfkill", "list"]),
                    expect: ReadBackExpect::Rfkill {
                        kind: match *kind {
                            "wlan" => "wlan",
                            "bluetooth" => "bluetooth",
                            _ => "all",
                        },
                        blocked: *action == "block",
                    },
                    label: format!("rfkill {kind}"),
                })
            }
            ["timedatectl", "set-timezone", zone] if valid_identity(zone, 128) => {
                Some(ReadBackCheck {
                    argv: argv(&["timedatectl", "show"]),
                    expect: ReadBackExpect::Contains(format!("Timezone={zone}")),
                    label: "timedatectl timezone".into(),
                })
            }
            ["tzutil", "/s", zone] if valid_identity(zone, 128) => Some(ReadBackCheck {
                argv: argv(&["tzutil", "/g"]),
                expect: ReadBackExpect::Exact((*zone).into()),
                label: "tzutil timezone".into(),
            }),
            ["systemsetup", "-settimezone", zone] if valid_identity(zone, 128) => {
                Some(ReadBackCheck {
                    argv: argv(&["systemsetup", "-gettimezone"]),
                    expect: ReadBackExpect::Contains(format!("Time Zone: {zone}")),
                    label: "systemsetup timezone".into(),
                })
            }
            ["networksetup", "-setairportpower", dev, state]
                if matches!(*state, "on" | "off") && valid_identity(dev, 64) =>
            {
                Some(ReadBackCheck {
                    argv: argv(&["networksetup", "-getairportpower", dev]),
                    expect: ReadBackExpect::Contains(
                        if *state == "on" { ": On" } else { ": Off" }.into(),
                    ),
                    label: format!("networksetup airport power {dev}"),
                })
            }
            ["blueutil", "--power", state] if matches!(*state, "1" | "0") => Some(ReadBackCheck {
                argv: argv(&["blueutil", "--power"]),
                expect: ReadBackExpect::Exact((*state).into()),
                label: "blueutil power".into(),
            }),
            ["xdg-mime", "default", desktop, mime]
                if valid_identity(desktop, 128) && valid_identity(mime, 128) =>
            {
                Some(ReadBackCheck {
                    argv: argv(&["xdg-mime", "query", "default", mime]),
                    expect: ReadBackExpect::Exact((*desktop).into()),
                    label: format!("xdg-mime default {mime}"),
                })
            }
            ["duti", "-s", bundle, scheme]
                if valid_identity(bundle, 128) && valid_identity(scheme, 64) =>
            {
                Some(ReadBackCheck {
                    argv: argv(&["duti", "-x", scheme]),
                    // `duti -x http` prints name/path/bundle-id
                    // lines; the bundle id line must appear.
                    expect: ReadBackExpect::Contains((*bundle).into()),
                    label: format!("duti {scheme} handler"),
                })
            }
            ["defaults", "write", domain, key, "-array", value]
                if valid_identity(domain, 128)
                    && valid_identity(key, 128)
                    && valid_identity(value, 128) =>
            {
                Some(ReadBackCheck {
                    argv: argv(&["defaults", "read", domain, key]),
                    expect: ReadBackExpect::Contains((*value).into()),
                    label: format!("defaults {domain} {key}"),
                })
            }
            ["powercfg", "/change", kind, minutes] => {
                // standby/monitor timeouts, AC and DC: query
                // the matching setting; value is seconds hex.
                let mapped = match *kind {
                    "standby-timeout-ac" | "standby-timeout-dc" => {
                        Some(("SUB_SLEEP", "STANDBYIDLE"))
                    }
                    "monitor-timeout-ac" | "monitor-timeout-dc" => Some(("SUB_VIDEO", "VIDEOIDLE")),
                    _ => None,
                };
                // Checked (proof31): overflowing minutes derive
                // no check instead of a wrapped-seconds one.
                match (
                    mapped,
                    parse_strict_u32(minutes, u32::MAX / 60).and_then(|m| m.checked_mul(60)),
                ) {
                    (Some((sub, setting)), Some(secs)) => Some(ReadBackCheck {
                        argv: argv(&["powercfg", "/QUERY", "SCHEME_CURRENT", sub, setting]),
                        expect: ReadBackExpect::PowerCfgIndex {
                            ac: kind.ends_with("-ac").then_some(secs),
                            dc: kind.ends_with("-dc").then_some(secs),
                        },
                        label: format!(
                            "powercfg {}",
                            kind.trim_end_matches("-ac").trim_end_matches("-dc")
                        ),
                    }),
                    _ => None,
                }
            }
            ["xrandr", "--output", output, "--mode", mode, ..]
                if valid_identity(output, 64) && valid_identity(mode, 64) =>
            {
                Some(ReadBackCheck {
                    argv: argv(&["xrandr", "--query"]),
                    expect: ReadBackExpect::DisplayMode {
                        output: (*output).into(),
                        mode: (*mode).into(),
                    },
                    label: format!("xrandr {output} mode"),
                })
            }
            ["powershell", ..] => powershell_check(&a),
            _ => None,
        };
        if let Some(check) = check {
            // AC+DC powercfg writes derive the same query;
            // merge them into one check verifying both
            // sides (proof32), last write per side wins.
            let merged = match &check.expect {
                ReadBackExpect::PowerCfgIndex { ac, dc } => checks
                    .iter_mut()
                    .find(|c| {
                        c.argv == check.argv
                            && matches!(c.expect, ReadBackExpect::PowerCfgIndex { .. })
                    })
                    .map(|existing| {
                        if let ReadBackExpect::PowerCfgIndex { ac: e_ac, dc: e_dc } =
                            &mut existing.expect
                        {
                            if ac.is_some() {
                                *e_ac = *ac;
                            }
                            if dc.is_some() {
                                *e_dc = *dc;
                            }
                        }
                    }),
                _ => None,
            };
            if merged.is_none() && !checks.contains(&check) {
                checks.push(check);
            }
        }
    }
    checks
}

/// Run the derived read-back checks for an applied plan.
/// A check whose tool cannot run or exits non-zero is a
/// mismatch, not a pass: the write claimed success through
/// that same tool, so its silence proves nothing.
pub fn verify_plan(runner: &dyn CommandRunner, plan: &BackendPlan, via: &str) -> VerifyOutcome {
    let checks = read_back_checks(plan, via);
    if checks.is_empty() {
        return VerifyOutcome::Unverifiable {
            reason: format!("no read-back query for {}", bounded_name(via)),
        };
    }
    for check in &checks {
        let out = match runner.run(&check.argv) {
            Ok(out) if out.success => out,
            Ok(out) => {
                return VerifyOutcome::Mismatch {
                    detail: format!(
                        "read-back {} failed: {}",
                        bounded_name(&check.label),
                        bounded_render(
                            out.stderr
                                .trim_matches(|c: char| c.is_ascii_whitespace())
                                .lines()
                                .next()
                                .unwrap_or("non-zero exit"),
                            128
                        )
                    ),
                };
            }
            Err(e) => {
                return VerifyOutcome::Mismatch {
                    detail: format!(
                        "read-back {} unavailable ({})",
                        bounded_name(&check.label),
                        bounded_owned(&e.to_string())
                    ),
                };
            }
        };
        if !stdout_judgeable(&out.stdout) {
            return VerifyOutcome::Mismatch {
                detail: format!(
                    "read back {} refused (oversized or invisible/control output)",
                    bounded_name(&check.label)
                ),
            };
        }
        let matched = match &check.expect {
            ReadBackExpect::Exact(want) => normalize_scalar(&out.stdout) == *want,
            ReadBackExpect::Contains(want) => contains_bounded(&collapse_ws(&out.stdout), want),
            ReadBackExpect::Token(want) => out
                .stdout
                .split_ascii_whitespace()
                .any(|t| t == want.as_str()),
            ReadBackExpect::Volume { tool, pct, muted } => {
                volume_matches(*tool, *pct, *muted, &out.stdout)
            }
            ReadBackExpect::DefaultPrinter(want) => {
                parse_lpstat_default(&out.stdout).as_deref() == Some(want.as_str())
            }
            ReadBackExpect::NmcliRadio { field, on } => {
                nmcli_radio_matches(field, *on, &out.stdout)
            }
            ReadBackExpect::Rfkill { kind, blocked } => rfkill_matches(kind, *blocked, &out.stdout),
            ReadBackExpect::DisplayMode { output, mode } => {
                xrandr_current_mode_is(output, mode, &out.stdout)
            }
            ReadBackExpect::PowerCfgIndex { ac, dc } => {
                powercfg_index_matches(*ac, *dc, &out.stdout)
            }
        };
        if !matched {
            let got = bounded_render(&collapse_ws(&out.stdout), 80);
            return VerifyOutcome::Mismatch {
                detail: format!("read back {} = {got:?}", bounded_name(&check.label)),
            };
        }
    }
    VerifyOutcome::Verified {
        checks: checks.len(),
    }
}

// ---------- journal ----------

/// One journal line: when, which step, what happened. Ids and
/// outcome codes only — never values, never argv.
#[derive(Clone, PartialEq, Eq)]
pub struct JournalEntry {
    pub at_unix: i64,
    pub step_id: String,
    pub code: &'static str,
}

impl std::fmt::Debug for JournalEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JournalEntry")
            .field("at_unix", &self.at_unix)
            .field("step_id", &bounded_name(&self.step_id))
            .field("code", &bounded_name(self.code))
            .finish()
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct ApplyJournal {
    pub entries: Vec<JournalEntry>,
}

impl std::fmt::Debug for ApplyJournal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApplyJournal")
            .field(
                "entries",
                &bounded_debug_items(&self.entries, |e| format!("{e:?}")),
            )
            .field("entries_total", &self.entries.len())
            .finish()
    }
}

/// Journal id shape, judged by byte length before any scan:
/// ASCII alphanumeric plus `.`/`_`/`-`, at least one visible
/// alphanumeric, no credential-shaped material.
fn valid_journal_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ID_CHARS
        && id.bytes().any(|b| b.is_ascii_alphanumeric())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !has_credential_material(id)
}

/// Known journal codes (no "dry-run": dry runs are never
/// journaled) with restrictiveness rank for duplicate merging:
/// an applied claim is the least restrictive, a rollback
/// failure the most.
fn journal_code_rank(code: &str) -> Option<u8> {
    Some(match code {
        "applied" => 0,
        "rolled-back" => 1,
        "not-run" => 2,
        "needs-confirmation" => 3,
        "skipped-dependency" => 4,
        "stored" => 5,
        "partial" => 6,
        "verify-failed" => 7,
        "rollback-failed" => 8,
        _ => return None,
    })
}

fn canonical_journal_code(code: &str) -> Option<&'static str> {
    Some(match code {
        "applied" => "applied",
        "stored" => "stored",
        "partial" => "partial",
        "needs-confirmation" => "needs-confirmation",
        "skipped-dependency" => "skipped-dependency",
        "verify-failed" => "verify-failed",
        "rolled-back" => "rolled-back",
        "rollback-failed" => "rollback-failed",
        "not-run" => "not-run",
        _ => return None,
    })
}

fn valid_journal_entry(e: &JournalEntry) -> bool {
    e.at_unix >= 0 && valid_journal_id(&e.step_id) && journal_code_rank(e.code).is_some()
}

/// Push, merging an adjacent duplicate (same epoch and id) to
/// the most restrictive code in either order.
fn push_journal_entry(entries: &mut Vec<JournalEntry>, entry: JournalEntry) {
    if let Some(last) = entries.last_mut() {
        if last.at_unix == entry.at_unix && last.step_id == entry.step_id {
            if journal_code_rank(entry.code) > journal_code_rank(last.code) {
                last.code = entry.code;
            }
            return;
        }
    }
    entries.push(entry);
}

/// Restrictive tombstone identity from a malformed journal
/// field: invisible/control padding is stripped only to name
/// the entry being tombstoned (never to grant an outcome),
/// and the result must be a valid journal id.
fn tombstone_journal_id(field: &str) -> Option<String> {
    let mut id = String::new();
    for c in field.chars() {
        if c.is_control() || is_invisible_char(c) {
            continue;
        }
        id.push(c);
        if id.len() > MAX_ID_CHARS {
            return None;
        }
    }
    let id = id.trim_matches(|c: char| c.is_ascii_whitespace());
    valid_journal_id(id).then(|| id.to_string())
}

/// Folded journal code candidate from a malformed field, for
/// tombstone judgement only.
fn tombstone_journal_code(field: &str) -> Option<&'static str> {
    let stripped: String = field
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_char(*c))
        .take(MAX_ID_CHARS)
        .collect();
    let folded = folded_identity(stripped.trim(), 32)?;
    [
        "applied",
        "stored",
        "partial",
        "needs-confirmation",
        "skipped-dependency",
        "verify-failed",
        "rolled-back",
        "rollback-failed",
        "not-run",
    ]
    .into_iter()
    .find(|code| folded_identity(code, 32).as_deref() == Some(folded.as_str()))
}

impl ApplyJournal {
    /// Bounded scan window over a forged entries vec (newest
    /// entries, in stored order).
    fn scanned(&self) -> &[JournalEntry] {
        &self.entries[self.entries.len().saturating_sub(MAX_JOURNAL_SCAN)..]
    }

    pub fn record(&mut self, report: &BatchReport, at_unix: i64) {
        if report.dry_run || at_unix < 0 {
            return; // dry runs are not history; epochs are non-negative
        }
        // Trim a forged over-budget journal to its newest
        // entries before recording; judge ids before cloning.
        if self.entries.len() > MAX_JOURNAL_ENTRIES {
            let drop = self.entries.len() - MAX_JOURNAL_ENTRIES;
            self.entries.drain(..drop);
        }
        let mut recorded: Vec<(String, &'static str)> = Vec::new();
        for step in report.scanned() {
            if !valid_journal_id(step.id) {
                continue;
            }
            let code = step.outcome.journal_code();
            // Duplicate ids in one batch merge most-restrictive
            // in either order instead of last-wins.
            if let Some((_, existing)) = recorded.iter_mut().find(|(id, _)| id == step.id) {
                if journal_code_rank(code) > journal_code_rank(existing) {
                    *existing = code;
                }
                continue;
            }
            recorded.push((step.id.to_string(), code));
        }
        if report.steps.len() > MAX_REPORT_SCAN {
            recorded.push(("batch.overflow".into(), "not-run"));
        }
        for (step_id, code) in recorded {
            push_journal_entry(
                &mut self.entries,
                JournalEntry {
                    at_unix,
                    step_id,
                    code,
                },
            );
        }
        if self.entries.len() > MAX_JOURNAL_ENTRIES {
            let drop = self.entries.len() - MAX_JOURNAL_ENTRIES;
            self.entries.drain(..drop);
        }
    }
    /// `at\tid\tcode` lines, newest last. Bounded serializer:
    /// only the newest valid entries the strict parser would
    /// accept are written (a forged id/code must not inject
    /// lines), adjacent duplicates merge most-restrictive, and
    /// the output reparses to exactly this tightened state.
    /// Benign journals round-trip exactly.
    pub fn to_text(&self) -> String {
        let mut valid: Vec<&JournalEntry> = Vec::new();
        for entry in self.scanned().iter().rev() {
            if valid.len() >= MAX_JOURNAL_ENTRIES {
                break;
            }
            if valid_journal_entry(entry) {
                valid.push(entry);
            }
        }
        valid.reverse();
        let mut merged: Vec<JournalEntry> = Vec::new();
        for entry in valid {
            push_journal_entry(&mut merged, entry.clone());
        }
        merged
            .iter()
            .map(|e| format!("{}\t{}\t{}\n", e.at_unix, e.step_id, e.code))
            .collect()
    }
    /// Tolerant reload: malformed lines skipped, bounded.
    /// Text past the on-disk cap restrictive-resets without
    /// scanning. A malformed line that still names a real id
    /// and a folded known code (extra fields, padded/respelled
    /// id or code, malformed epoch) tombstones that id to
    /// `not-run` instead of leaving an earlier applied claim
    /// standing; exact duplicates merge most-restrictive in
    /// either order.
    pub fn from_text(text: &str) -> Self {
        if text.len() > MAX_JOURNAL_TEXT_BYTES {
            return ApplyJournal::default();
        }
        let mut entries: Vec<JournalEntry> = Vec::new();
        // Malformed duplicates seen before their exact twin:
        // (epoch if judgeable, id). Bounded; past the cap the
        // journal restrictive-resets (later exact entries
        // tombstone instead of granting).
        let mut pending: Vec<(Option<i64>, String)> = Vec::new();
        let mut poisoned = false;
        for line in text.lines() {
            // Bounded field scan: at most five fields judged,
            // no whole-line split allocation.
            let mut fields = line.split('\t');
            let (Some(at), Some(id), Some(code)) = (fields.next(), fields.next(), fields.next())
            else {
                continue;
            };
            let extra = fields.next().is_some();
            // Canonical non-negative epoch only (proof25).
            let canonical = !at.is_empty()
                && at.len() <= 19
                && at.bytes().all(|b| b.is_ascii_digit())
                && (at.len() == 1 || !at.starts_with('0'));
            let at_unix = if canonical {
                at.parse::<i64>().ok()
            } else {
                None
            };
            let exact_code = canonical_journal_code(code);
            if !extra && at_unix.is_some() && exact_code.is_some() && valid_journal_id(id) {
                let at_unix = at_unix.unwrap_or(0);
                let mut code = exact_code.unwrap_or("not-run");
                if poisoned
                    || pending.iter().any(|(pending_at, pending_id)| {
                        pending_id == id
                            && pending_at.is_none_or(|pending_at| pending_at == at_unix)
                    })
                {
                    code = "not-run";
                }
                push_journal_entry(
                    &mut entries,
                    JournalEntry {
                        at_unix,
                        step_id: id.to_string(),
                        code,
                    },
                );
            } else if let (Some(tomb_id), Some(_)) =
                (tombstone_journal_id(id), tombstone_journal_code(code))
            {
                // Malformed duplicate: tombstone, never grant.
                // A dry-run code is not a journal code at all,
                // so it neither grants nor tombstones. With no
                // exact twin yet, the tombstone pends for a
                // same-epoch exact duplicate in either order;
                // a lone malformed line is simply skipped.
                let existing_at = entries
                    .iter()
                    .filter(|e| e.step_id == tomb_id)
                    .map(|e| e.at_unix)
                    .max();
                match (at_unix, existing_at) {
                    (Some(at), Some(existing)) if existing <= at => {
                        push_journal_entry(
                            &mut entries,
                            JournalEntry {
                                at_unix: at,
                                step_id: tomb_id,
                                code: "not-run",
                            },
                        );
                    }
                    (None, Some(existing)) => {
                        push_journal_entry(
                            &mut entries,
                            JournalEntry {
                                at_unix: existing,
                                step_id: tomb_id,
                                code: "not-run",
                            },
                        );
                    }
                    _ => {
                        if pending.len() >= MAX_JOURNAL_ENTRIES {
                            poisoned = true;
                        } else if !pending.iter().any(|(pending_at, pending_id)| {
                            *pending_at == at_unix && *pending_id == tomb_id
                        }) {
                            pending.push((at_unix, tomb_id));
                        }
                    }
                }
            } else {
                continue;
            }
            if entries.len() > MAX_JOURNAL_ENTRIES * 2 {
                entries.drain(..MAX_JOURNAL_ENTRIES);
            }
        }
        if entries.len() > MAX_JOURNAL_ENTRIES {
            entries.drain(..entries.len() - MAX_JOURNAL_ENTRIES);
        }
        Self { entries }
    }
    /// Last outcome code recorded for a step id: the valid
    /// entry with the newest epoch in the bounded window,
    /// ties merged most-restrictive. Forged codes/ids/epochs
    /// never serve.
    pub fn last_outcome(&self, step_id: &str) -> Option<&'static str> {
        if !valid_journal_id(step_id) {
            return None;
        }
        let mut best: Option<(i64, &'static str)> = None;
        for entry in self.scanned() {
            if entry.step_id != step_id || !valid_journal_entry(entry) {
                continue;
            }
            match best {
                None => best = Some((entry.at_unix, entry.code)),
                Some((at, _)) if entry.at_unix > at => best = Some((entry.at_unix, entry.code)),
                Some((at, code))
                    if entry.at_unix == at
                        && journal_code_rank(entry.code) > journal_code_rank(code) =>
                {
                    best = Some((at, entry.code))
                }
                _ => {}
            }
        }
        best.map(|(_, code)| code)
    }
    pub fn summary(&self) -> String {
        let valid: Vec<&JournalEntry> = self
            .scanned()
            .iter()
            .filter(|e| valid_journal_entry(e))
            .collect();
        if valid.is_empty() {
            return "No settings batches applied yet".into();
        }
        let shown = &valid[valid.len().saturating_sub(MAX_JOURNAL_ENTRIES)..];
        let applied = shown.iter().filter(|e| e.code == "applied").count();
        format!(
            "{} journal entries, {} applied, last at {}{}",
            shown.len(),
            applied,
            shown.last().map(|e| e.at_unix).unwrap_or(0),
            if self.entries.len() > MAX_JOURNAL_ENTRIES {
                " (journal truncated)"
            } else {
                ""
            }
        )
    }
}

// ---------- host wiring: profile apply + bundle import ----------

/// Config-document key -> system-plan row id, for every key
/// whose change has a backend plan. Keys not listed are
/// stored preferences (theme, accent, ...) or handled by
/// their own effect path (volume/brightness/radios); the
/// batch engine must not claim them. Exact spelling only:
/// a folded respelling never grants a plan (see
/// `classify_config_key`, which restricts instead).
const ROW_KEYS: &[(&str, &str)] = &[
    ("power.sleep_min", "power.sleep"),
    ("power.screen_off_min", "power.screen_off"),
    ("time.language", "time.language"),
    ("time.keyboard_layout", "time.keyboard_layout"),
    ("display.night_light", "display.night_light"),
    ("sound.system_sounds", "sound.system_sounds"),
    ("network.metered", "network.metered"),
    ("power.battery_saver", "power.battery_saver"),
    ("bluetooth.discoverable", "bluetooth.discoverable"),
    ("printers.duplex", "printers.duplex"),
    ("printers.color", "printers.color"),
    ("power.lid_action", "power.lid_action"),
    ("accounts.lock_after_min", "accounts.lock_after"),
    (
        "accounts.require_password_on_wake",
        "accounts.require_password_on_wake",
    ),
    ("privacy.location", "privacy.location"),
    ("accessibility.reduce_motion", "accessibility.reduce_motion"),
    ("accessibility.large_cursor", "accessibility.large_cursor"),
    ("accessibility.sticky_keys", "accessibility.sticky_keys"),
    ("accessibility.screen_reader", "accessibility.screen_reader"),
];

pub fn row_id_for_config_key(key: &str) -> Option<&'static str> {
    ROW_KEYS
        .iter()
        .find(|(known, _)| *known == key)
        .map(|(_, row)| *row)
}

/// Core host-surface keys -> host module. Exact spelling only.
const HOST_KEYS: &[(&str, &str)] = &[
    ("privacy.microphone", "privacy_security"),
    ("privacy.camera", "privacy_security"),
    ("privacy.activity_history", "privacy_security"),
    ("storage.sense", "storage"),
    ("storage.cleanup_schedule", "storage"),
    ("accessibility.high_contrast", "accessibility"),
    ("accessibility.text_scale_pct", "accessibility"),
    ("time.time_format", "time_language"),
    ("time.date_format", "time_language"),
    ("time.first_day", "time_language"),
    // Round-2 surfaces: core keys the reconstruction overlays.
    ("power.plan", "power"),
    ("power.battery_saver", "power"),
    ("power.screen_off_min", "power"),
    ("power.sleep_min", "power"),
    ("bluetooth.enabled", "devices"),
    ("bluetooth.discoverable", "devices"),
    ("printers.default", "devices"),
    ("gaming.game_mode", "gaming"),
    ("gaming.capture", "gaming"),
    ("accounts.auto_login", "accounts"),
    ("personalization.taskbar_clock", "personalization"),
    ("sound.volume_pct", "sound"),
    ("sound.muted", "sound"),
    ("sound.system_sounds", "sound"),
    ("update.channel", "system_update"),
    ("update.auto", "system_update"),
];

/// Host-executor surface a changed config key belongs to, if
/// any: extension overrides (`ext.<module>.*`) and the core
/// host-surface keys. One batch step per surface, however many
/// of its keys changed. Exact spelling only; folded
/// respellings restrict, never grant.
pub fn host_module_for_config_key(key: &str) -> Option<&'static str> {
    if let Some(rest) = key.strip_prefix("ext.") {
        let module = rest.split('.').next()?;
        // Apps extension keys (uninstall picker, agent toggle)
        // do not change host defaults/startup by themselves.
        if module == "apps" {
            return None;
        }
        return crate::settings_registry::HOST_MODULES
            .iter()
            .copied()
            .find(|m| *m == module);
    }
    HOST_KEYS
        .iter()
        .find(|(known, _)| *known == key)
        .map(|(_, module)| *module)
}

/// One changed key judged exact and folded. A folded match is
/// a respelling (case/separator/fullwidth/circled/combining/
/// invisible/confusable/accented, including invisible padding
/// that cannot shield the key) of a known row/host key: it
/// restricts — tombstoning its exact twin in either order —
/// and never grants execution.
#[derive(Default)]
struct KeyClass {
    exact_row: Option<&'static str>,
    folded_row: Option<&'static str>,
    exact_host: Option<&'static str>,
    folded_host: Option<&'static str>,
}

fn classify_config_key(key: &str) -> KeyClass {
    let mut class = KeyClass {
        exact_row: row_id_for_config_key(key),
        exact_host: host_module_for_config_key(key),
        ..KeyClass::default()
    };
    if class.exact_row.is_some() && class.exact_host.is_some() {
        return class;
    }
    // Fold with a bounded output; dropped padding/separators/
    // marks never count toward the bound, so padding cannot
    // shield a restrictive respelling. The scan is linear in
    // the key, which the aggregate budget already capped.
    let Some(folded) = fold_identity_key(key, 96) else {
        return class;
    };
    if folded.is_empty() {
        return class;
    }
    if class.exact_row.is_none() {
        class.folded_row = ROW_KEYS
            .iter()
            .find(|(known, _)| {
                known.bytes().filter(|b| b.is_ascii_alphanumeric()).count() == folded.len()
                    && fold_identity_key(known, 96).as_deref() == Some(folded.as_str())
            })
            .map(|(_, row)| *row);
    }
    if class.exact_host.is_none() {
        class.folded_host = HOST_KEYS
            .iter()
            .find(|(known, _)| {
                known.bytes().filter(|b| b.is_ascii_alphanumeric()).count() == folded.len()
                    && fold_identity_key(known, 96).as_deref() == Some(folded.as_str())
            })
            .map(|(_, module)| *module)
            .or_else(|| {
                // Folded extension override: `ext` + module,
                // with or without a folded remainder. The apps
                // surface stays excluded in every spelling.
                crate::settings_registry::HOST_MODULES
                    .iter()
                    .copied()
                    .filter(|module| *module != "apps")
                    .find(|module| {
                        fold_identity_key(module, 96).is_some_and(|folded_module| {
                            // length judged in the prefix test below
                            folded
                                .strip_prefix("ext")
                                .is_some_and(|rest| rest.starts_with(&folded_module))
                        })
                    })
            });
    }
    // An exact key is never its own folded twin.
    if class.folded_row == class.exact_row {
        class.folded_row = None;
    }
    if class.folded_host == class.exact_host {
        class.folded_host = None;
    }
    class
}

/// Steps for a whole-document change (profile apply, bundle
/// import): one step per changed key that has a backend
/// plan, built from the NEW settings, with the inverse built
/// from the OLD settings for rollback. Keys whose value
/// cannot form a safe plan are returned in `unplannable`
/// (id + reason) so the caller reports them stored-only
/// instead of dropping them silently. Duplicate row ids
/// (two keys mapping to one row) collapse to one step; a
/// folded/malformed duplicate tombstones the row in either
/// order, and an over-budget key list restrictive-resets
/// (no steps, every recognized row stored-only).
pub fn steps_for_config_change(
    snap: &Snapshot,
    old: &Settings,
    new: &Settings,
    changed_keys: &[String],
) -> (Vec<ApplyStep>, Vec<(&'static str, String)>) {
    let over_budget = changed_keys.len() > MAX_CHANGED_KEYS;
    let judged = &changed_keys[..changed_keys.len().min(MAX_CHANGED_KEYS)];
    // First pass: exact rows and folded tombstones, both
    // orders, before any plan is built.
    let mut exact_rows: Vec<&'static str> = Vec::new();
    let mut tombstoned: Vec<&'static str> = Vec::new();
    for key in judged {
        let class = classify_config_key(key);
        if let Some(row) = class.exact_row {
            if !exact_rows.contains(&row) {
                exact_rows.push(row);
            }
        }
        if let Some(row) = class.folded_row {
            if !tombstoned.contains(&row) {
                tombstoned.push(row);
            }
        }
    }
    let mut steps: Vec<ApplyStep> = Vec::new();
    let mut unplannable: Vec<(&'static str, String)> = Vec::new();
    for row_id in exact_rows {
        if over_budget {
            unplannable.push((row_id, "changed-key budget exceeded; stored only".into()));
            continue;
        }
        if tombstoned.contains(&row_id) {
            unplannable.push((row_id, "respelled duplicate config key; stored only".into()));
            continue;
        }
        match crate::settings::system_plan_for(snap, new, row_id) {
            Ok(Some(mut plan)) => {
                // Step identity is the row id, whatever the
                // platform planner labelled its plan.
                plan.id = row_id;
                let inverse = crate::settings::system_plan_for(snap, old, row_id)
                    .ok()
                    .flatten()
                    .map(|mut inv| {
                        inv.id = row_id;
                        inv
                    });
                // A plan (or inverse) that fails validation —
                // credential argv, flood, hostile identity —
                // is stored-only, never executed.
                let valid = validate_plan(&plan)
                    .and_then(|()| inverse.as_ref().map_or(Ok(()), validate_plan));
                if let Err(error) = valid {
                    unplannable.push((row_id, bounded_owned(&error.to_string())));
                    continue;
                }
                let mut step = ApplyStep::new(plan);
                if let Some(inv) = inverse {
                    step = step.with_inverse(inv);
                }
                steps.push(step);
            }
            Ok(None) => {}
            Err(reason) => unplannable.push((row_id, bounded_owned(&reason))),
        }
    }
    // Folded rows with no exact twin still report stored-only
    // instead of vanishing.
    for row_id in tombstoned {
        if !unplannable.iter().any(|(id, _)| *id == row_id) {
            unplannable.push((
                row_id,
                if over_budget {
                    "changed-key budget exceeded; stored only".into()
                } else {
                    "respelled duplicate config key; stored only".into()
                },
            ));
        }
    }
    if over_budget {
        unplannable.push((
            "config.change",
            "changed-key budget exceeded; stored only".into(),
        ));
    }
    (steps, unplannable)
}

pub(crate) fn host_step_id(module: &str) -> &'static str {
    match module {
        "input" => "host.input",
        "accessibility" => "host.accessibility",
        "time_language" => "host.time_language",
        "multitasking" => "host.multitasking",
        "privacy_security" => "host.privacy_security",
        "search" => "host.search",
        "storage" => "host.storage",
        "apps" => "host.apps",
        "notifications" => "host.notifications",
        "power" => "host.power",
        "devices" => "host.devices",
        "gaming" => "host.gaming",
        "accounts" => "host.accounts",
        "personalization" => "host.personalization",
        "sound" => "host.sound",
        "display" => "host.display",
        "system_update" => "host.system_update",
        "explorer_options" => "host.explorer_options",
        "speech" => "host.speech",
        "advanced" => "host.advanced",
        _ => "host.unknown",
    }
}

pub fn run_config_change_batch(
    runner: &dyn CommandRunner,
    snap: &Snapshot,
    old: &Settings,
    new: &Settings,
    changed_keys: &[String],
    options: BatchOptions,
) -> Result<BatchReport, BatchError> {
    run_config_change_batch_with_cfg(
        runner,
        snap,
        old,
        new,
        changed_keys,
        options,
        &crate::settings::load_config_file(),
    )
}

/// `run_config_change_batch` with the persisted config injected
/// (host-surface reconstruction reads extension overrides from
/// it; callers write the document before running the batch).
/// Folded respellings tombstone their host surface in either
/// order and report stored-only; an over-budget key list
/// restrictive-resets every surface.
pub fn run_config_change_batch_with_cfg(
    runner: &dyn CommandRunner,
    snap: &Snapshot,
    old: &Settings,
    new: &Settings,
    changed_keys: &[String],
    options: BatchOptions,
    cfg: &foundation::Config,
) -> Result<BatchReport, BatchError> {
    let (steps, unplannable) = steps_for_config_change(snap, old, new, changed_keys);
    // Steps carry no explicit verify_key: the engine derives
    // read-back checks from each applied plan's argv and
    // re-reads the system through the same runner, so
    // "applied, verified" is measured, not assumed. Rows
    // whose backend has no query form apply unverified.
    let mut report = run_batch(runner, &steps, options, &|_| Ok(()))?;
    for (id, reason) in unplannable {
        report.steps.push(StepReport {
            id,
            label: id.to_string(),
            outcome: if options.dry_run {
                StepOutcome::DryRun { gated: false }
            } else {
                StepOutcome::StoredOnly {
                    reason: bounded_owned(&reason),
                }
            },
        });
    }
    // Host-executor surfaces: one step per surface whose keys
    // changed. Confirmation-gated like every host write; a
    // partial outcome is reported as partial, never upgraded.
    // A key with a precise core plan above (power.sleep_min,
    // bluetooth.discoverable, sound.system_sounds, ...) must
    // not ALSO trigger the whole-page host executor: that
    // would double-apply the same preference, re-apply
    // unrelated stored page preferences the document never
    // asked to change, and bypass the core step's inverse.
    // The host step still runs when another key of the same
    // surface without a core plan changed. A folded respelling
    // of any host/row key tombstones its surface instead.
    let over_budget = changed_keys.len() > MAX_CHANGED_KEYS;
    let judged = &changed_keys[..changed_keys.len().min(MAX_CHANGED_KEYS)];
    let mut host_modules: Vec<&'static str> = Vec::new();
    let mut tombstoned: Vec<&'static str> = Vec::new();
    for key in judged {
        let class = classify_config_key(key);
        if let Some(module) = class.folded_host {
            if !tombstoned.contains(&module) {
                tombstoned.push(module);
            }
        }
        if class.exact_row.is_some() {
            continue;
        }
        if let Some(module) = class.exact_host {
            if !host_modules.contains(&module) {
                host_modules.push(module);
            }
        }
    }
    for module in &tombstoned {
        if !host_modules.contains(module) {
            host_modules.push(module);
        }
    }
    for module in host_modules {
        let id = host_step_id(module);
        let restricted = over_budget || tombstoned.contains(&module);
        let outcome = if restricted {
            if options.dry_run {
                StepOutcome::DryRun { gated: false }
            } else {
                StepOutcome::StoredOnly {
                    reason: if over_budget {
                        "changed-key budget exceeded; stored only".into()
                    } else {
                        "respelled duplicate config key; stored only".into()
                    },
                }
            }
        } else if options.dry_run {
            StepOutcome::DryRun { gated: true }
        } else if !options.confirmed {
            StepOutcome::NeedsConfirmation
        } else {
            match crate::settings_registry::host_apply_outcome(
                module,
                cfg,
                runner,
                crate::settings_personalization::OsKind::current(),
            ) {
                Some(out) => match out.status {
                    crate::settings_backends::HostStatus::Applied => StepOutcome::Applied {
                        via: "host executor",
                        verified: false,
                    },
                    crate::settings_backends::HostStatus::Partial => StepOutcome::Partial {
                        detail: bounded_owned(&out.message),
                    },
                    crate::settings_backends::HostStatus::Refused
                    | crate::settings_backends::HostStatus::Unavailable => {
                        StepOutcome::StoredOnly {
                            reason: bounded_owned(&out.message),
                        }
                    }
                },
                None => StepOutcome::StoredOnly {
                    reason: format!("no host executor for {module}"),
                },
            }
        };
        report.steps.push(StepReport {
            id,
            label: format!("{module} host surface"),
            outcome,
        });
    }
    if over_budget {
        report.steps.push(StepReport {
            id: "host.unknown",
            label: "host surface".into(),
            outcome: if options.dry_run {
                StepOutcome::DryRun { gated: false }
            } else {
                StepOutcome::StoredOnly {
                    reason: "changed-key budget exceeded; stored only".into(),
                }
            },
        });
    }
    Ok(report)
}

/// Where the apply journal persists beside the other shell
/// state (ids + outcome codes only, never values).
pub fn journal_path(data_dir: &std::path::Path) -> std::path::PathBuf {
    data_dir.join("settings-apply-journal.txt")
}

impl ApplyJournal {
    pub fn load_from(path: &std::path::Path) -> Self {
        // Bounded, regular files only: a planted FIFO must
        // not block the status read and an oversized file
        // must not be slurped whole (512 capped lines fit
        // well under this).
        const MAX_JOURNAL_BYTES: u64 = 512 * 1024;
        // Single non-blocking regular-only open: the old
        // metadata-then-open pair let a swap to a FIFO
        // between check and open block the status read.
        let Some(buf) = crate::core::read_bytes_bounded(path, MAX_JOURNAL_BYTES, true) else {
            return ApplyJournal::default();
        };
        String::from_utf8(buf)
            .map(|t| ApplyJournal::from_text(&t))
            .unwrap_or_default()
    }
    pub fn save_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        use std::io::Write;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        // Unique create_new temp + rename, owner-only on
        // Unix: a predictable temp name would let a
        // pre-planted symlink redirect the truncate onto
        // another file.
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp = path.with_extension(format!("txt.tmp-{}-{nonce}", std::process::id()));
        let write_tmp = |tmp: &std::path::Path| -> std::io::Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(tmp)?;
            f.write_all(self.to_text().as_bytes())?;
            f.sync_all()
        };
        if let Err(e) = write_tmp(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        match std::fs::rename(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                Err(e)
            }
        }
    }
    /// Record a report and persist; returns the journal
    /// summary for the status line. A save failure is
    /// reported in the summary, never hidden.
    pub fn record_and_save(path: &std::path::Path, report: &BatchReport, at_unix: i64) -> String {
        let mut journal = ApplyJournal::load_from(path);
        journal.record(report, at_unix);
        match journal.save_to(path) {
            Ok(()) => journal.summary(),
            Err(e) => format!(
                "{} (journal save failed: {})",
                journal.summary(),
                bounded_owned(&e.to_string())
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn proof8_volume_clamp_never_false_verifies() {
        // A write claiming 150% (or -5%) must not verify
        // against a clamped 100/0 read-back.
        assert_eq!(parse_written_pct("150%"), None);
        assert_eq!(parse_written_pct("-5%"), None);
        assert_eq!(parse_written_pct("1.5"), None);
        assert_eq!(parse_written_pct("100%"), Some(100));
        assert!(!volume_matches(
            VolumeTool::PactlVolume,
            Some(100),
            None,
            "Volume: front-left: 98304 / 150% / 10.00 dB"
        ));
    }

    #[test]
    fn proof8_rollback_inverse_confirmation_not_auto_granted() {
        let mut inverse = plan("a", &["tool", "a-off"]);
        inverse.confirmation_required = true;
        let steps = vec![
            ApplyStep::new(plan("a", &["tool", "a-on"])).with_inverse(inverse),
            ApplyStep::new(plan("b", &["tool", "b-on"])),
        ];
        // The gated inverse is part of what confirmation covers.
        assert_eq!(confirmation_needed(&steps, false), vec!["a"]);
        let r = runner_ok(&["tool a-on", "tool a-off"]);
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert!(
            matches!(report.steps[0].outcome, StepOutcome::RollbackFailed { .. }),
            "unconfirmed gated inverse ran: {:?}",
            report.steps[0].outcome
        );
        assert!(!r.calls().iter().any(|c| c.join(" ") == "tool a-off"));
        // With confirmation the same rollback proceeds.
        let r = runner_ok(&["tool a-on", "tool a-off"]);
        let report = run_batch(
            &r,
            &steps,
            BatchOptions {
                confirmed: true,
                ..Default::default()
            },
            NO_VERIFY,
        )
        .unwrap();
        assert!(matches!(
            report.steps[0].outcome,
            StepOutcome::RolledBack { .. }
        ));
    }

    #[test]
    fn proof8_journal_junk_prefix_and_text_injection() {
        let mut text = "junk\n".repeat(MAX_JOURNAL_ENTRIES * 4 + 10);
        text.push_str("100\tstep.a\tapplied\n");
        let loaded = ApplyJournal::from_text(&text);
        assert_eq!(loaded.last_outcome("step.a"), Some("applied"));
        // Forged entries must not inject extra journal lines.
        let forged = ApplyJournal {
            entries: vec![
                JournalEntry {
                    at_unix: 1,
                    step_id: "a\t999\tstep.b\tapplied".into(),
                    code: "applied",
                },
                JournalEntry {
                    at_unix: 2,
                    step_id: "ok".into(),
                    code: "applied",
                },
            ],
        };
        let back = ApplyJournal::from_text(&forged.to_text());
        assert_eq!(back.entries.len(), 1);
        assert_eq!(back.entries[0].step_id, "ok");
        assert_eq!(back.last_outcome("step.b"), None);
    }

    #[test]
    fn proof8_partial_is_a_failure() {
        let outcome = StepOutcome::Partial {
            detail: "1 of 2 legs".into(),
        };
        assert!(outcome.is_failure());
        let report = BatchReport {
            steps: vec![StepReport {
                id: "a",
                label: "a".into(),
                outcome,
            }],
            dry_run: false,
        };
        assert_eq!(report.failure_count(), 1);
        assert!(
            report.summary().contains("1 partially applied"),
            "{}",
            report.summary()
        );
    }
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    fn plan(id: &'static str, argv: &[&str]) -> BackendPlan {
        BackendPlan {
            id,
            label: id.to_string(),
            alternatives: vec![("tool", vec![argv.iter().map(|s| s.to_string()).collect()])],
            confirmation_required: false,
        }
    }
    fn runner_ok(cmds: &[&str]) -> MockRunner {
        let mut r = MockRunner::default();
        for c in cmds {
            let argv: Vec<&str> = c.split(' ').collect();
            r = r.on(&argv, CommandOutput::ok(""));
        }
        r
    }
    const NO_VERIFY: &dyn Fn(&str) -> Result<(), String> = &|_| Ok(());

    #[test]
    fn dependency_order_and_skip() {
        let steps = vec![
            ApplyStep::new(plan("network.join", &["nmcli", "join"])).depends_on(&["network.wifi"]),
            ApplyStep::new(plan("network.wifi", &["nmcli", "wifi", "on"])),
        ];
        let r = runner_ok(&["nmcli wifi on", "nmcli join"]);
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert_eq!(report.steps[0].id, "network.wifi");
        assert!(report.all_applied());
        // Wifi fails -> join skipped, not run.
        let r = runner_ok(&[]);
        let report = run_batch(
            &r,
            &steps,
            BatchOptions {
                policy: FailurePolicy::BestEffort,
                ..Default::default()
            },
            NO_VERIFY,
        )
        .unwrap();
        assert!(matches!(
            report.steps[1].outcome,
            StepOutcome::SkippedDependency { .. }
        ));
    }

    #[test]
    fn validation_refuses_bad_batches() {
        let dup = vec![
            ApplyStep::new(plan("a", &["x"])),
            ApplyStep::new(plan("a", &["y"])),
        ];
        assert_eq!(order_steps(&dup), Err(BatchError::DuplicateId("a")));
        let cycle = vec![
            ApplyStep::new(plan("a", &["x"])).depends_on(&["b"]),
            ApplyStep::new(plan("b", &["y"])).depends_on(&["a"]),
        ];
        assert!(matches!(
            order_steps(&cycle),
            Err(BatchError::DependencyCycle(_))
        ));
        let unknown = vec![ApplyStep::new(plan("a", &["x"])).depends_on(&["ghost"])];
        assert!(matches!(
            order_steps(&unknown),
            Err(BatchError::UnknownDependency { .. })
        ));
    }

    #[test]
    fn confirmation_aggregation_and_gating() {
        let mut gated = plan("power.sleep", &["pmset", "sleep", "10"]);
        gated.confirmation_required = true;
        let steps = vec![
            ApplyStep::new(plan("sound.volume", &["wpctl", "set", "60"])),
            ApplyStep::new(gated),
        ];
        assert_eq!(confirmation_needed(&steps, false), vec!["power.sleep"]);
        assert!(confirmation_needed(&steps, true).is_empty());
        let r = runner_ok(&["wpctl set 60", "pmset sleep 10"]);
        let report = run_batch(
            &r,
            &steps,
            BatchOptions {
                policy: FailurePolicy::BestEffort,
                ..Default::default()
            },
            NO_VERIFY,
        )
        .unwrap();
        assert_eq!(report.needs_confirmation(), vec!["power.sleep"]);
        assert_eq!(report.applied_count(), 1);
        let report = run_batch(
            &r,
            &steps,
            BatchOptions {
                confirmed: true,
                ..Default::default()
            },
            NO_VERIFY,
        )
        .unwrap();
        assert!(report.all_applied());
    }

    #[test]
    fn rollback_on_failure_reverse_order() {
        let steps = vec![
            ApplyStep::new(plan("a", &["tool", "a-on"]))
                .with_inverse(plan("a.off", &["tool", "a-off"])),
            ApplyStep::new(plan("b", &["tool", "b-on"]))
                .with_inverse(plan("b.off", &["tool", "b-off"])),
            ApplyStep::new(plan("c", &["tool", "c-on"])), // will fail
        ];
        let r = runner_ok(&["tool a-on", "tool b-on", "tool a-off", "tool b-off"]);
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert!(matches!(
            report.steps[0].outcome,
            StepOutcome::RolledBack { .. }
        ));
        assert!(matches!(
            report.steps[1].outcome,
            StepOutcome::RolledBack { .. }
        ));
        assert!(matches!(
            report.steps[2].outcome,
            StepOutcome::StoredOnly { .. }
        ));
        assert!(report.summary().contains("2 rolled back"));
        // Rollback itself failing is loud.
        let r = runner_ok(&["tool a-on", "tool b-on"]);
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert!(matches!(
            report.steps[0].outcome,
            StepOutcome::RollbackFailed { .. }
        ));
    }

    #[test]
    fn verify_failed_counts_as_failure() {
        let steps =
            vec![ApplyStep::new(plan("sound.volume", &["wpctl", "set", "60"])).verify("volume=60")];
        let r = runner_ok(&["wpctl set 60"]);
        let verifier =
            |key: &str| -> Result<(), String> { Err(format!("read back volume=30, wanted {key}")) };
        let report = run_batch(&r, &steps, BatchOptions::default(), &verifier).unwrap();
        assert!(matches!(
            report.steps[0].outcome,
            StepOutcome::VerifyFailed { .. }
        ));
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert_eq!(
            report.steps[0].outcome,
            StepOutcome::Applied {
                via: "tool",
                verified: true
            }
        );
    }

    #[test]
    fn dry_run_executes_nothing() {
        let mut gated = plan("b", &["tool", "b"]);
        gated.confirmation_required = true;
        let steps = vec![
            ApplyStep::new(plan("a", &["tool", "a"])),
            ApplyStep::new(gated),
        ];
        let r = runner_ok(&[]);
        let report = run_batch(
            &r,
            &steps,
            BatchOptions {
                dry_run: true,
                ..Default::default()
            },
            NO_VERIFY,
        )
        .unwrap();
        assert!(report.summary().starts_with("Dry run: 2 changes"));
        assert_eq!(report.steps[1].outcome, StepOutcome::DryRun { gated: true });
        assert!(r.calls().is_empty());
    }

    #[test]
    fn stop_policy_marks_not_run() {
        let steps = vec![
            ApplyStep::new(plan("a", &["tool", "a"])),
            ApplyStep::new(plan("b", &["tool", "b"])),
        ];
        let r = runner_ok(&["tool b"]);
        let report = run_batch(
            &r,
            &steps,
            BatchOptions {
                policy: FailurePolicy::StopOnFailure,
                ..Default::default()
            },
            NO_VERIFY,
        )
        .unwrap();
        assert_eq!(report.steps[1].outcome, StepOutcome::NotRun);
    }

    #[test]
    fn journal_round_trip_and_bounds() {
        let steps = vec![ApplyStep::new(plan("a", &["tool", "a"]))];
        let r = runner_ok(&["tool a"]);
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        let mut j = ApplyJournal::default();
        j.record(&report, 1_700_000_000);
        assert_eq!(j.last_outcome("a"), Some("applied"));
        let text = j.to_text();
        assert_eq!(ApplyJournal::from_text(&text), j);
        // Garbage tolerated, dry runs not journaled.
        let j2 = ApplyJournal::from_text("garbage\n1\ta\tbogus\n2\tb\tstored\n");
        assert_eq!(j2.entries.len(), 1);
        let dry = run_batch(
            &r,
            &steps,
            BatchOptions {
                dry_run: true,
                ..Default::default()
            },
            NO_VERIFY,
        )
        .unwrap();
        j.record(&dry, 1_700_000_100);
        assert_eq!(j.entries.len(), 1);
    }
    #[test]
    fn read_back_derivation_covers_stock_tools() {
        let gset = BackendPlan {
            id: "power.sleep",
            label: "sleep".into(),
            alternatives: vec![(
                "gsettings",
                vec![
                    vec![
                        "gsettings".into(),
                        "set".into(),
                        "org.gnome.settings-daemon.plugins.power".into(),
                        "sleep-inactive-ac-type".into(),
                        "suspend".into(),
                    ],
                    vec![
                        "gsettings".into(),
                        "set".into(),
                        "org.gnome.settings-daemon.plugins.power".into(),
                        "sleep-inactive-ac-timeout".into(),
                        "600".into(),
                    ],
                ],
            )],
            confirmation_required: false,
        };
        let checks = read_back_checks(&gset, "gsettings");
        assert_eq!(checks.len(), 2);
        assert_eq!(
            checks[1].argv,
            vec![
                "gsettings",
                "get",
                "org.gnome.settings-daemon.plugins.power",
                "sleep-inactive-ac-timeout"
            ]
        );
        assert_eq!(checks[1].expect, ReadBackExpect::Exact("600".into()));
        // Unknown via / unknown tool: no checks, honestly.
        assert!(read_back_checks(&gset, "pmset").is_empty());
        assert!(read_back_checks(&plan("a", &["tool", "a"]), "tool").is_empty());
        // defaults -bool reads back as 1/0.
        let d = plan(
            "accessibility.reduce_motion",
            &[
                "defaults",
                "write",
                "com.apple.universalaccess",
                "reduceMotion",
                "-bool",
                "true",
            ],
        );
        let mut d = d;
        d.alternatives[0].0 = "defaults";
        let checks = read_back_checks(&d, "defaults");
        assert_eq!(checks[0].expect, ReadBackExpect::Exact("1".into()));
        assert_eq!(normalize_scalar("uint32 600\n"), "600");
        assert_eq!(normalize_scalar("'suspend'"), "suspend");
    }

    fn plan_via(id: &'static str, via: &'static str, steps: &[&[&str]]) -> BackendPlan {
        BackendPlan {
            id,
            label: id.to_string(),
            alternatives: vec![(
                via,
                steps
                    .iter()
                    .map(|argv| argv.iter().map(|s| s.to_string()).collect())
                    .collect(),
            )],
            confirmation_required: false,
        }
    }

    #[test]
    fn read_back_derivation_covers_audio_and_lpoptions() {
        // wpctl volume+mute (the plan_volume shape).
        let p = plan_via(
            "sound.volume",
            "wpctl",
            &[
                &["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "0"],
                &["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "60%"],
            ],
        );
        let checks = read_back_checks(&p, "wpctl");
        assert_eq!(checks.len(), 2);
        assert!(checks
            .iter()
            .all(|c| c.argv == ["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"]));
        assert!(checks.iter().any(|c| c.expect
            == ReadBackExpect::Volume {
                tool: VolumeTool::Wpctl,
                pct: Some(60),
                muted: None
            }));
        assert!(checks.iter().any(|c| c.expect
            == ReadBackExpect::Volume {
                tool: VolumeTool::Wpctl,
                pct: None,
                muted: Some(false)
            }));
        // pactl + amixer + osascript shapes.
        let p = plan_via(
            "sound.volume",
            "pactl",
            &[
                &["pactl", "set-sink-mute", "@DEFAULT_SINK@", "1"],
                &["pactl", "set-sink-volume", "@DEFAULT_SINK@", "45%"],
            ],
        );
        let checks = read_back_checks(&p, "pactl");
        assert_eq!(checks[0].argv, ["pactl", "get-sink-mute", "@DEFAULT_SINK@"]);
        assert_eq!(
            checks[1].argv,
            ["pactl", "get-sink-volume", "@DEFAULT_SINK@"]
        );
        let p = plan_via(
            "sound.volume",
            "amixer",
            &[&["amixer", "sset", "Master", "60%", "unmute"]],
        );
        let checks = read_back_checks(&p, "amixer");
        assert_eq!(checks[0].argv, ["amixer", "sget", "Master"]);
        assert_eq!(
            checks[0].expect,
            ReadBackExpect::Volume {
                tool: VolumeTool::Amixer,
                pct: Some(60),
                muted: Some(false)
            }
        );
        let p = plan_via(
            "sound.volume",
            "osascript",
            &[&[
                "osascript",
                "-e",
                "set volume output volume 60",
                "-e",
                "set volume output muted true",
            ]],
        );
        let checks = read_back_checks(&p, "osascript");
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].argv, ["osascript", "-e", "get volume settings"]);
        // Relative / toggle writes claim no absolute state:
        // no check, honestly unverifiable.
        let p = plan_via(
            "sound.volume",
            "wpctl",
            &[&["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "5%+"]],
        );
        assert!(read_back_checks(&p, "wpctl").is_empty());
        let p = plan_via(
            "sound.volume",
            "amixer",
            &[&["amixer", "sset", "Master", "60%", "toggle"]],
        );
        assert!(read_back_checks(&p, "amixer").is_empty());
        // lpoptions default + options.
        let p = plan_via(
            "printers.default",
            "lpoptions",
            &[&["lpoptions", "-d", "Laser"]],
        );
        let checks = read_back_checks(&p, "lpoptions");
        assert_eq!(checks[0].argv, ["lpstat", "-d"]);
        assert_eq!(
            checks[0].expect,
            ReadBackExpect::DefaultPrinter("Laser".into())
        );
        let p = plan_via(
            "printers.option",
            "lpoptions",
            &[&[
                "lpoptions",
                "-p",
                "Laser",
                "-o",
                "sides=two-sided-long-edge",
                "-o",
                "print-color-mode=monochrome",
            ]],
        );
        let checks = read_back_checks(&p, "lpoptions");
        assert_eq!(checks.len(), 2);
        assert!(checks
            .iter()
            .all(|c| c.argv == ["lpoptions", "-p", "Laser"]));
        assert_eq!(
            checks[0].expect,
            ReadBackExpect::Token("sides=two-sided-long-edge".into())
        );
    }

    #[test]
    fn verify_plan_audio_and_printer_read_backs() {
        // wpctl: exact re-read verifies; a different volume
        // or a mute disagreement is a mismatch, and mixer
        // quantization within tolerance still verifies.
        let p = plan_via(
            "sound.volume",
            "wpctl",
            &[
                &["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "0"],
                &["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "60%"],
            ],
        );
        let ok = MockRunner::new().on(
            &["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"],
            CommandOutput::ok("Volume: 0.60\n"),
        );
        assert_eq!(
            verify_plan(&ok, &p, "wpctl"),
            VerifyOutcome::Verified { checks: 2 }
        );
        let wrong = MockRunner::new().on(
            &["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"],
            CommandOutput::ok("Volume: 0.30 [MUTED]\n"),
        );
        assert!(matches!(
            verify_plan(&wrong, &p, "wpctl"),
            VerifyOutcome::Mismatch { .. }
        ));
        // amixer hardware steps: 59% for a 60% write verifies,
        // muted-when-unmute-claimed does not.
        let p = plan_via(
            "sound.volume",
            "amixer",
            &[&["amixer", "sset", "Master", "60%", "unmute"]],
        );
        let ok = MockRunner::new().on(
            &["amixer", "sget", "Master"],
            CommandOutput::ok("  Front Left: Playback 40 [59%] [-20.00dB] [on]\n"),
        );
        assert!(matches!(
            verify_plan(&ok, &p, "amixer"),
            VerifyOutcome::Verified { .. }
        ));
        let muted = MockRunner::new().on(
            &["amixer", "sget", "Master"],
            CommandOutput::ok("  Front Left: Playback 40 [60%] [-20.00dB] [off]\n"),
        );
        assert!(matches!(
            verify_plan(&muted, &p, "amixer"),
            VerifyOutcome::Mismatch { .. }
        ));
        // osascript re-read.
        let p = plan_via(
            "sound.volume",
            "osascript",
            &[&[
                "osascript",
                "-e",
                "set volume output volume 60",
                "-e",
                "set volume output muted false",
            ]],
        );
        let ok = MockRunner::new().on(
            &["osascript", "-e", "get volume settings"],
            CommandOutput::ok(
                "output volume:60, input volume:50, alert volume:100, output muted:false\n",
            ),
        );
        assert!(matches!(
            verify_plan(&ok, &p, "osascript"),
            VerifyOutcome::Verified { .. }
        ));
        // Printer default: exact name verifies; a longer name
        // sharing the prefix, and no default, do not.
        let p = plan_via(
            "printers.default",
            "lpoptions",
            &[&["lpoptions", "-d", "Laser"]],
        );
        let ok = MockRunner::new().on(
            &["lpstat", "-d"],
            CommandOutput::ok("system default destination: Laser\n"),
        );
        assert!(matches!(
            verify_plan(&ok, &p, "lpoptions"),
            VerifyOutcome::Verified { .. }
        ));
        let prefix = MockRunner::new().on(
            &["lpstat", "-d"],
            CommandOutput::ok("system default destination: LaserJet\n"),
        );
        assert!(matches!(
            verify_plan(&prefix, &p, "lpoptions"),
            VerifyOutcome::Mismatch { .. }
        ));
        let none = MockRunner::new().on(
            &["lpstat", "-d"],
            CommandOutput::ok("no system default destination\n"),
        );
        assert!(matches!(
            verify_plan(&none, &p, "lpoptions"),
            VerifyOutcome::Mismatch { .. }
        ));
        // Printer options: token must be present exactly.
        let p = plan_via(
            "printers.option",
            "lpoptions",
            &[&["lpoptions", "-p", "Laser", "-o", "sides=one-sided"]],
        );
        let ok = MockRunner::new().on(
            &["lpoptions", "-p", "Laser"],
            CommandOutput::ok("copies=1 sides=one-sided media=Letter\n"),
        );
        assert!(matches!(
            verify_plan(&ok, &p, "lpoptions"),
            VerifyOutcome::Verified { .. }
        ));
        let other = MockRunner::new().on(
            &["lpoptions", "-p", "Laser"],
            CommandOutput::ok("copies=1 sides=two-sided-long-edge media=Letter\n"),
        );
        assert!(matches!(
            verify_plan(&other, &p, "lpoptions"),
            VerifyOutcome::Mismatch { .. }
        ));
    }

    #[test]
    fn batch_verifies_via_read_back() {
        let steps = vec![ApplyStep::new(BackendPlan {
            id: "display.night_light",
            label: "night light".into(),
            alternatives: vec![(
                "gsettings",
                vec![vec![
                    "gsettings".into(),
                    "set".into(),
                    "org.gnome.settings-daemon.plugins.color".into(),
                    "night-light-enabled".into(),
                    "true".into(),
                ]],
            )],
            confirmation_required: false,
        })];
        // Write exits 0 and read-back agrees: verified.
        let r = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.settings-daemon.plugins.color",
                    "night-light-enabled",
                    "true",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.settings-daemon.plugins.color",
                    "night-light-enabled",
                ],
                CommandOutput::ok("true\n"),
            );
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert_eq!(
            report.steps[0].outcome,
            StepOutcome::Applied {
                via: "gsettings",
                verified: true
            }
        );
        assert_eq!(report.verified_count(), 1);
        assert!(report.summary().contains("1 applied (1 verified)"));
        // Write exits 0 but read-back disagrees: verify failed.
        let r = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.gnome.settings-daemon.plugins.color",
                    "night-light-enabled",
                    "true",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &[
                    "gsettings",
                    "get",
                    "org.gnome.settings-daemon.plugins.color",
                    "night-light-enabled",
                ],
                CommandOutput::ok("false\n"),
            );
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert!(matches!(
            report.steps[0].outcome,
            StepOutcome::VerifyFailed { .. }
        ));
        // Read-back tool missing: also a failure, never a pass.
        let r = runner_ok(&[
            "gsettings set org.gnome.settings-daemon.plugins.color night-light-enabled true",
        ]);
        let report = run_batch(&r, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert!(matches!(
            report.steps[0].outcome,
            StepOutcome::VerifyFailed { .. }
        ));
    }

    #[test]
    fn config_key_mapping_covers_system_rows_only() {
        assert_eq!(
            row_id_for_config_key("power.sleep_min"),
            Some("power.sleep")
        );
        assert_eq!(
            row_id_for_config_key("accounts.lock_after_min"),
            Some("accounts.lock_after")
        );
        assert_eq!(
            row_id_for_config_key("display.night_light"),
            Some("display.night_light")
        );
        // Stored-only / own-effect keys never enter the batch.
        assert_eq!(row_id_for_config_key("personalization.theme"), None);
        assert_eq!(row_id_for_config_key("sound.volume_pct"), None);
        assert_eq!(row_id_for_config_key("network.wifi"), None);
        assert_eq!(row_id_for_config_key("ext.anything"), None);
    }

    #[test]
    fn config_change_batch_dry_run_and_journal() {
        let snap = Snapshot::default();
        let old = Settings::default();
        let mut new = Settings::default();
        new.night_light = !old.night_light;
        new.sleep_min = if old.sleep_min == 10 { 30 } else { 10 };
        let changed = vec![
            "display.night_light".to_string(),
            "power.sleep_min".to_string(),
            "personalization.theme".to_string(),
            // Duplicate mapping collapses to one step.
            "power.sleep_min".to_string(),
        ];
        let (steps, unplannable) = steps_for_config_change(&snap, &old, &new, &changed);
        assert_eq!(steps.len() + unplannable.len(), 2);
        // Every step carries an inverse from the old settings.
        assert!(steps.iter().all(|s| s.inverse.is_some()));
        let runner = MockRunner::new();
        let report = run_config_change_batch(
            &runner,
            &snap,
            &old,
            &new,
            &changed,
            BatchOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(report.steps.len(), 2);
        // power.sleep_min has a precise core plan, so it must
        // not also trigger the whole-page host.power executor.
        assert!(
            report.steps.iter().all(|s| s.id != "host.power"),
            "core-planned key double-applied via host page: {:?}",
            report.steps.iter().map(|s| s.id).collect::<Vec<_>>()
        );
        // A same-surface key without a core plan still runs
        // the host executor exactly once.
        let report = run_config_change_batch(
            &runner,
            &snap,
            &old,
            &new,
            &[
                "power.sleep_min".to_string(),
                "power.plan".to_string(),
                "power.plan".to_string(),
            ],
            BatchOptions {
                dry_run: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            report.steps.iter().filter(|s| s.id == "host.power").count(),
            1
        );
        assert!(report.summary().contains("Dry run"));
        assert!(runner.calls().is_empty(), "dry run executes nothing");
        // Journal round-trips through disk shape.
        let mut journal = ApplyJournal::default();
        journal.record(&report, 100);
        assert!(journal.entries.is_empty(), "dry runs are not history");
    }

    #[test]
    fn read_back_derivation_covers_radios_timezone_defaults_display() {
        let cases: &[(&str, &[&str], &[&str])] = &[
            (
                "nmcli",
                &["nmcli", "radio", "wifi", "off"],
                &["nmcli", "radio"],
            ),
            (
                "nmcli",
                &["nmcli", "radio", "all", "off"],
                &["nmcli", "radio"],
            ),
            ("rfkill", &["rfkill", "block", "all"], &["rfkill", "list"]),
            (
                "timedatectl",
                &["timedatectl", "set-timezone", "Europe/Paris"],
                &["timedatectl", "show"],
            ),
            (
                "tzutil",
                &["tzutil", "/s", "India Standard Time"],
                &["tzutil", "/g"],
            ),
            (
                "systemsetup",
                &["systemsetup", "-settimezone", "Europe/Paris"],
                &["systemsetup", "-gettimezone"],
            ),
            (
                "networksetup",
                &["networksetup", "-setairportpower", "en0", "on"],
                &["networksetup", "-getairportpower", "en0"],
            ),
            (
                "blueutil",
                &["blueutil", "--power", "1"],
                &["blueutil", "--power"],
            ),
            (
                "xdg-mime",
                &[
                    "xdg-mime",
                    "default",
                    "firefox.desktop",
                    "x-scheme-handler/https",
                ],
                &["xdg-mime", "query", "default", "x-scheme-handler/https"],
            ),
            (
                "duti",
                &["duti", "-s", "org.mozilla.firefox", "https"],
                &["duti", "-x", "https"],
            ),
            (
                "xrandr",
                &[
                    "xrandr",
                    "--output",
                    "eDP-1",
                    "--mode",
                    "1920x1080",
                    "--rate",
                    "60",
                ],
                &["xrandr", "--query"],
            ),
        ];
        for (via, write, query) in cases {
            let checks = read_back_checks(&plan_via("x", via, &[write]), via);
            assert_eq!(checks.len(), 1, "{write:?}");
            assert_eq!(checks[0].argv, *query, "{write:?}");
        }
        // defaults -array (AppleLanguages) verifies by containment.
        let checks = read_back_checks(
            &plan_via(
                "time.locale",
                "defaults",
                &[&[
                    "defaults",
                    "write",
                    "NSGlobalDomain",
                    "AppleLanguages",
                    "-array",
                    "es-ES",
                ]],
            ),
            "defaults",
        );
        assert_eq!(checks[0].expect, ReadBackExpect::Contains("es-ES".into()));
        // powercfg /change maps to the QUERY setting, seconds hex.
        let checks = read_back_checks(
            &plan_via(
                "power.sleep_timeout",
                "powercfg",
                &[
                    &["powercfg", "/change", "standby-timeout-ac", "10"],
                    &["powercfg", "/change", "standby-timeout-dc", "10"],
                ],
            ),
            "powercfg",
        );
        assert_eq!(checks.len(), 1, "AC+DC dedupe to one query");
        assert_eq!(
            checks[0].expect,
            ReadBackExpect::PowerCfgIndex {
                ac: Some(600),
                dc: Some(600)
            }
        );
        // Honestly unverifiable shapes derive nothing.
        for (via, write) in [
            ("nmcli", &["nmcli", "radio", "bluetooth", "on"][..]),
            (
                "netsh",
                &[
                    "netsh",
                    "interface",
                    "set",
                    "interface",
                    "name=Wi-Fi",
                    "admin=enabled",
                ][..],
            ),
            ("explorer", &["explorer.exe", "ms-settings:defaultapps"][..]),
            (
                "powercfg",
                &["powercfg", "/SETACTIVE", "SCHEME_CURRENT"][..],
            ),
        ] {
            assert!(
                read_back_checks(&plan_via("x", via, &[write]), via).is_empty(),
                "{write:?}"
            );
        }
    }

    #[test]
    fn radio_and_display_read_back_parsers_are_exact() {
        let table = "WIFI-HW  WIFI     WWAN-HW  WWAN\nenabled  disabled enabled  disabled\n";
        assert!(nmcli_radio_matches("wifi", false, table));
        assert!(!nmcli_radio_matches("wifi", true, table));
        assert!(nmcli_radio_matches("airplane", true, table));
        let rf = "0: phy0: Wireless LAN\n\tSoft blocked: yes\n\tHard blocked: no\n1: hci0: Bluetooth\n\tSoft blocked: no\n";
        assert!(rfkill_matches("wlan", true, rf));
        assert!(!rfkill_matches("all", true, rf), "bluetooth unblocked");
        assert!(rfkill_matches("bluetooth", false, rf));
        assert!(!rfkill_matches("wlan", true, ""));
        let xr = "eDP-1 connected primary 1920x1080+0+0\n   1920x1080     60.00*+  59.94\n   1280x720      60.00\nHDMI-1 connected\n   1280x720      60.00*\n";
        assert!(xrandr_current_mode_is("eDP-1", "1920x1080", xr));
        assert!(
            !xrandr_current_mode_is("eDP-1", "1280x720", xr),
            "advertised, not current"
        );
        assert!(xrandr_current_mode_is("HDMI-1", "1280x720", xr));
    }

    #[test]
    fn powershell_template_read_back() {
        use crate::settings_backends_platform as pb;
        use crate::settings_display::Platform;
        let caps = pb::ToolCaps::all();
        // Real planned shapes derive checks through the same templates.
        let vol = pb::plan_volume_for(Platform::Windows, &caps, 60, true);
        let checks = read_back_checks(&vol, "powershell");
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].argv, pb::win_volume_get_argv());
        assert_eq!(
            checks[0].expect,
            ReadBackExpect::Volume {
                tool: VolumeTool::WinPowerShell,
                pct: Some(60),
                muted: Some(true)
            }
        );
        let bright = pb::plan_brightness_for(Platform::Windows, &caps, 70);
        let checks = read_back_checks(&bright, "powershell");
        assert_eq!(checks[0].argv, pb::win_brightness_get_argv());
        assert_eq!(checks[0].expect, ReadBackExpect::Exact("70".into()));
        let locale = pb::plan_locale_for(Platform::Windows, &caps, "es").unwrap();
        let checks = read_back_checks(&locale, "powershell");
        assert_eq!(checks[0].argv, pb::win_culture_get_argv());
        assert_eq!(checks[0].expect, ReadBackExpect::Exact("es-ES".into()));
        // Arbitrary scripts derive nothing.
        let p = plan_via(
            "x",
            "powershell",
            &[&["powershell", "-Command", "Remove-Item C:\\"]],
        );
        assert!(read_back_checks(&p, "powershell").is_empty());
        // End to end: write ok, get-script agrees -> verified.
        let get_argv = pb::win_volume_get_argv();
        let get_refs: Vec<&str> = get_argv.iter().map(|s| s.as_str()).collect();
        let write_argv = &vol.alternatives[0].1[0];
        let write_refs: Vec<&str> = write_argv.iter().map(|s| s.as_str()).collect();
        let r = MockRunner::new()
            .on(&write_refs, CommandOutput::ok(""))
            .on(&get_refs, CommandOutput::ok("60 True\n"));
        assert_eq!(
            verify_plan(&r, &vol, "powershell"),
            VerifyOutcome::Verified { checks: 1 }
        );
        let r = MockRunner::new()
            .on(&write_refs, CommandOutput::ok(""))
            .on(&get_refs, CommandOutput::ok("30 False\n"));
        assert!(matches!(
            verify_plan(&r, &vol, "powershell"),
            VerifyOutcome::Mismatch { .. }
        ));
    }

    #[test]
    fn host_surface_batch_steps_gate_and_report() {
        let snap = Snapshot::default();
        let old = Settings::default();
        let mut new = Settings::default();
        new.camera = true;
        let changed = vec![
            "privacy.camera".to_string(),
            "ext.input.pointer.speed_pct".to_string(),
            "ext.input.keyboard.repeat_delay_ms".to_string(),
            "personalization.theme".to_string(),
        ];
        assert_eq!(
            host_module_for_config_key("ext.privacy_security.privacy.camera"),
            Some("privacy_security")
        );
        assert_eq!(host_module_for_config_key("personalization.theme"), None);
        // Round-2 surfaces: extension keys and mapped core keys.
        assert_eq!(
            host_module_for_config_key("ext.notifications.global.banners_enabled"),
            Some("notifications")
        );
        // Applet host surfaces (advanced / explorer_options /
        // speech) apply through the applet-backend sync, not a
        // batch host step: mapping them here would double-apply.
        assert_eq!(
            host_module_for_config_key("ext.advanced.env.expand_preview"),
            None
        );
        assert_eq!(
            host_module_for_config_key("ext.explorer_options.explorer.show_hidden"),
            None
        );
        assert_eq!(
            host_module_for_config_key("ext.speech.speech.enabled"),
            None
        );
        assert_eq!(host_module_for_config_key("power.plan"), Some("power"));
        assert_eq!(
            host_module_for_config_key("update.channel"),
            Some("system_update")
        );
        assert_eq!(host_step_id("notifications"), "host.notifications");
        assert_eq!(host_step_id("advanced"), "host.advanced");
        // Round-2 non-applet pages are batch host surfaces too,
        // each with its own step id (never host.unknown).
        for module in crate::settings_applet_backends::NON_APPLET_HOST_EXECUTOR_MODULES {
            let key = format!("ext.{module}.some.row");
            assert_eq!(host_module_for_config_key(&key), Some(*module), "{key}");
            assert_eq!(host_step_id(module), format!("host.{module}"), "{module}");
        }
        let cfg = foundation::Config::new();
        // Dry run: host steps planned + gated, nothing executes.
        let runner = MockRunner::new();
        let report = run_config_change_batch_with_cfg(
            &runner,
            &snap,
            &old,
            &new,
            &changed,
            BatchOptions {
                dry_run: true,
                ..Default::default()
            },
            &cfg,
        )
        .unwrap();
        let host: Vec<_> = report
            .steps
            .iter()
            .filter(|s| s.id.starts_with("host."))
            .collect();
        assert_eq!(host.len(), 2, "one step per surface: {:?}", report.steps);
        assert!(host
            .iter()
            .all(|s| s.outcome == StepOutcome::DryRun { gated: true }));
        assert!(runner.calls().is_empty());
        // Unconfirmed: needs confirmation, never runs.
        let runner = MockRunner::new();
        let report = run_config_change_batch_with_cfg(
            &runner,
            &snap,
            &old,
            &new,
            &changed,
            BatchOptions {
                confirmed: false,
                policy: FailurePolicy::BestEffort,
                ..Default::default()
            },
            &cfg,
        )
        .unwrap();
        assert!(report
            .steps
            .iter()
            .filter(|s| s.id.starts_with("host."))
            .all(|s| s.outcome == StepOutcome::NeedsConfirmation));
        assert!(
            runner.calls().is_empty(),
            "unconfirmed host steps must not run"
        );
        // Confirmed with no tools answering: stored-only with the
        // executor's reasons, never a fake applied.
        let runner = MockRunner::new();
        let report = run_config_change_batch_with_cfg(
            &runner,
            &snap,
            &old,
            &new,
            &changed,
            BatchOptions {
                confirmed: true,
                policy: FailurePolicy::BestEffort,
                ..Default::default()
            },
            &cfg,
        )
        .unwrap();
        for step in report.steps.iter().filter(|s| s.id.starts_with("host.")) {
            assert!(
                matches!(
                    step.outcome,
                    StepOutcome::StoredOnly { .. } | StepOutcome::Partial { .. }
                ),
                "{}: {:?}",
                step.id,
                step.outcome
            );
        }
        assert!(report.summary().contains("stored only") || report.summary().contains("partially"));
    }

    #[test]
    fn proof4_verify_failed_step_is_rolled_back() {
        // The command applied, then read-back disagreed:
        // rollback must still run the inverse for that step,
        // not leave the unverified change in place.
        let steps = vec![ApplyStep::new(plan("a", &["tool", "a-on"]))
            .with_inverse(plan("a.off", &["tool", "a-off"]))
            .verify("a=on")];
        let r = runner_ok(&["tool a-on", "tool a-off"]);
        let verifier = |_: &str| -> Result<(), String> { Err("read back a=off".into()) };
        let report = run_batch(&r, &steps, BatchOptions::default(), &verifier).unwrap();
        assert!(
            matches!(report.steps[0].outcome, StepOutcome::RolledBack { .. }),
            "got {:?}",
            report.steps[0].outcome
        );
    }

    #[test]
    fn proof4_apply_journal_partial_and_hostile_lines() {
        let mut journal = ApplyJournal::default();
        journal.record(
            &BatchReport {
                steps: vec![StepReport {
                    id: "host.display",
                    label: "display".into(),
                    outcome: StepOutcome::Partial {
                        detail: "some legs".into(),
                    },
                }],
                dry_run: false,
            },
            7,
        );
        let back = ApplyJournal::from_text(&journal.to_text());
        assert_eq!(back.last_outcome("host.display"), Some("partial"));
        // Extra fields / padded ids are not our format and
        // must not forge an applied outcome.
        let hostile = "7\thost.display\tapplied\textra\n8\t host.display\tapplied\n9\thost.display\tapplied\n";
        let loaded = ApplyJournal::from_text(hostile);
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].at_unix, 9);
    }
}

#[cfg(test)]
mod proof25_tests {
    use super::*;
    #[test]
    fn proof25_journal_canonical_epochs_and_no_dry_run_code() {
        let loaded = ApplyJournal::from_text(
            "007\ta\tapplied\n-0\tb\tapplied\n-5\tc\tapplied\n5\td\tdry-run\n6\te\tapplied\n",
        );
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].step_id, "e");
        let forged = ApplyJournal {
            entries: vec![
                JournalEntry {
                    at_unix: -1,
                    step_id: "a".into(),
                    code: "applied",
                },
                JournalEntry {
                    at_unix: 5,
                    step_id: "b".into(),
                    code: "dry-run",
                },
                JournalEntry {
                    at_unix: 6,
                    step_id: "c".into(),
                    code: "applied",
                },
            ],
        };
        assert_eq!(forged.to_text(), "6\tc\tapplied\n");
        // Recording at a negative epoch writes no history.
        let report = BatchReport {
            dry_run: false,
            steps: vec![StepReport {
                id: "a",
                label: "A".into(),
                outcome: StepOutcome::Applied {
                    via: "x",
                    verified: true,
                },
            }],
        };
        let mut journal = ApplyJournal::default();
        journal.record(&report, -5);
        assert!(journal.entries.is_empty());
    }

    fn plan_via(id: &'static str, via: &'static str, steps: &[&[&str]]) -> BackendPlan {
        BackendPlan {
            id,
            label: id.to_string(),
            alternatives: vec![(
                via,
                steps
                    .iter()
                    .map(|argv| argv.iter().map(|s| s.to_string()).collect())
                    .collect(),
            )],
            confirmation_required: false,
        }
    }

    #[test]
    fn proof31_rfkill_garbage_hard_block_and_contradiction_never_verify_unblock() {
        let garbage = "0: phy0: Wireless LAN\n\tSoft blocked: maybe\n\tHard blocked: no\n";
        assert!(
            !rfkill_matches("wlan", false, garbage),
            "garbage soft state verified unblock"
        );
        let hard = "0: phy0: Wireless LAN\n\tSoft blocked: no\n\tHard blocked: yes\n";
        assert!(
            !rfkill_matches("wlan", false, hard),
            "hard-blocked device verified unblock"
        );
        let contra =
            "0: phy0: Wireless LAN\n\tSoft blocked: no\n\tSoft blocked: yes\n\tHard blocked: no\n";
        assert!(
            !rfkill_matches("wlan", false, contra),
            "contradictory soft lines verified unblock"
        );
        let ok = "0: phy0: Wireless LAN\n\tSoft blocked: no\n\tHard blocked: no\n";
        assert!(rfkill_matches("wlan", false, ok));
    }

    #[test]
    fn proof31_pactl_contradictory_channels_and_mute_never_verify() {
        assert!(
            !volume_matches(
                VolumeTool::PactlVolume,
                Some(60),
                None,
                "Volume: front-left: 39321 / 60% / -13.29 dB, front-right: 0 / 0% / -inf dB"
            ),
            "first channel hid a 0% second channel"
        );
        assert!(
            !volume_matches(
                VolumeTool::PactlMute,
                None,
                Some(true),
                "Mute: yes\nMute: no\n"
            ),
            "contradictory mute lines verified muted"
        );
        assert!(volume_matches(
            VolumeTool::PactlVolume,
            Some(60),
            None,
            "Volume: front-left: 39321 / 60% / -13.29 dB, front-right: 39321 / 60% / -13.29 dB"
        ));
    }

    #[test]
    fn proof31_powercfg_huge_minutes_derive_no_check() {
        let p = plan_via(
            "power.sleep_timeout",
            "powercfg",
            &[&["powercfg", "/change", "standby-timeout-ac", "71582789"]],
        );
        assert!(
            read_back_checks(&p, "powercfg").is_empty(),
            "overflowing minutes derived a wrapped-seconds check"
        );
    }

    #[test]
    fn proof31_contains_read_back_rejects_numeric_prefix_collisions() {
        use crate::settings_backends::{CommandOutput, MockRunner};
        let p = plan_via("power.sleep", "pmset", &[&["pmset", "-a", "sleep", "1"]]);
        let r = MockRunner::new().on(&["pmset", "-g"], CommandOutput::ok(" sleep 10\n"));
        assert!(
            matches!(verify_plan(&r, &p, "pmset"), VerifyOutcome::Mismatch { .. }),
            "sleep 10 verified a sleep 1 write"
        );
        let p = plan_via("display.dpms", "xset", &[&["xset", "dpms", "0", "0", "6"]]);
        let r = MockRunner::new().on(
            &["xset", "q"],
            CommandOutput::ok("DPMS (Energy Star):\n  Standby: 0  Suspend: 0  Off: 60\n"),
        );
        assert!(
            matches!(verify_plan(&r, &p, "xset"), VerifyOutcome::Mismatch { .. }),
            "Off: 60 verified an Off: 6 write"
        );
        let r = MockRunner::new().on(
            &["xset", "q"],
            CommandOutput::ok("DPMS (Energy Star):\n  Standby: 0  Suspend: 0  Off: 6\n"),
        );
        assert!(matches!(
            verify_plan(&r, &p, "xset"),
            VerifyOutcome::Verified { .. }
        ));
    }
}

#[cfg(test)]
mod proof32_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    fn plan_via(id: &'static str, via: &'static str, steps: &[&[&str]]) -> BackendPlan {
        BackendPlan {
            id,
            label: id.to_string(),
            alternatives: vec![(
                via,
                steps
                    .iter()
                    .map(|argv| argv.iter().map(|s| s.to_string()).collect())
                    .collect(),
            )],
            confirmation_required: false,
        }
    }

    #[test]
    fn proof32_powercfg_ac_dc_swapped_indexes_never_verify() {
        let p = plan_via(
            "power.sleep",
            "powercfg",
            &[
                &["powercfg", "/change", "standby-timeout-ac", "1"],
                &["powercfg", "/change", "standby-timeout-dc", "2"],
            ],
        );
        // AC holds the DC value and vice versa: both writes are
        // wrong, yet each hex string appears somewhere.
        let r = MockRunner::new().on(
            &["powercfg", "/QUERY", "SCHEME_CURRENT", "SUB_SLEEP", "STANDBYIDLE"],
            CommandOutput::ok(
                "Current AC Power Setting Index: 0x00000078\nCurrent DC Power Setting Index: 0x0000003c\n",
            ),
        );
        assert!(
            matches!(
                verify_plan(&r, &p, "powercfg"),
                VerifyOutcome::Mismatch { .. }
            ),
            "swapped AC/DC indexes verified"
        );
        // A lone AC write must not verify off the DC line.
        let p = plan_via(
            "power.sleep",
            "powercfg",
            &[&[
                "powercfg",
                "/SETACVALUEINDEX",
                "SCHEME_CURRENT",
                "SUB_SLEEP",
                "STANDBYIDLE",
                "60",
            ]],
        );
        let r = MockRunner::new().on(
            &["powercfg", "/QUERY", "SCHEME_CURRENT", "SUB_SLEEP", "STANDBYIDLE"],
            CommandOutput::ok(
                "Current AC Power Setting Index: 0x00000078\nCurrent DC Power Setting Index: 0x0000003c\n",
            ),
        );
        assert!(
            matches!(
                verify_plan(&r, &p, "powercfg"),
                VerifyOutcome::Mismatch { .. }
            ),
            "AC write verified off the DC line"
        );
        // Correct sides still verify.
        let p = plan_via(
            "power.sleep",
            "powercfg",
            &[
                &["powercfg", "/change", "standby-timeout-ac", "1"],
                &["powercfg", "/change", "standby-timeout-dc", "2"],
            ],
        );
        let r = MockRunner::new().on(
            &["powercfg", "/QUERY", "SCHEME_CURRENT", "SUB_SLEEP", "STANDBYIDLE"],
            CommandOutput::ok(
                "Current AC Power Setting Index: 0x0000003c\nCurrent DC Power Setting Index: 0x00000078\n",
            ),
        );
        assert!(matches!(
            verify_plan(&r, &p, "powercfg"),
            VerifyOutcome::Verified { .. }
        ));
    }

    #[test]
    fn proof32_xrandr_two_current_modes_or_garbage_star_not_current() {
        let two = "eDP-1 connected 1920x1080+0+0\n   1920x1080 60.00*\n   1280x720 60.00*\n";
        assert!(
            !xrandr_current_mode_is("eDP-1", "1920x1080", two),
            "two starred modes read as a definite current mode"
        );
        let garbage = "eDP-1 connected\n   1920x1080 60.00 garbage*\n";
        assert!(
            !xrandr_current_mode_is("eDP-1", "1920x1080", garbage),
            "star glued to a garbage token counted as current"
        );
        let ok = "eDP-1 connected 1920x1080+0+0\n   1920x1080 60.00*+ 59.94\n   1280x720 60.00\n";
        assert!(xrandr_current_mode_is("eDP-1", "1920x1080", ok));
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, MockRunner};

    fn plan(id: &'static str, argv: &[&str]) -> BackendPlan {
        BackendPlan {
            id,
            label: id.to_string(),
            alternatives: vec![("tool", vec![argv.iter().map(|s| s.to_string()).collect()])],
            confirmation_required: false,
        }
    }
    const NO_VERIFY: &dyn Fn(&str) -> Result<(), String> = &|_| Ok(());

    #[test]
    fn backlog_owed_named_not_claimed() {
        assert!(TESTING_BACKLOG_OWED.contains("owner chief/hardware"));
        assert!(TESTING_BACKLOG_OWED.contains("real-hardware apply-engine smoke"));
        assert!(TESTING_BACKLOG_OWED.contains("Windows/macOS/Linux"));
        assert!(TESTING_BACKLOG_OWED.contains("not claimed done"));
    }

    #[test]
    fn invisible_class_complete_and_identity_refused() {
        for c in [
            '\u{00ad}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2060}',
            '\u{2065}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{fff0}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
            '\u{e0fff}',
        ] {
            assert!(is_invisible_char(c), "U+{:04X} not invisible", c as u32);
        }
        // Invisible-only / punctuation-only identities refuse,
        // never sanitize into another identity.
        for id in ["\u{115f}", "\u{2800}", "\u{e0020}a", "a\u{200b}", "...", ""] {
            let steps = vec![ApplyStep::new(plan(id, &["tool", "x"]))];
            assert!(order_steps(&steps).is_err(), "identity {id:?} granted");
        }
        assert!(order_steps(&[ApplyStep::new(plan("a.b-c_d", &["tool", "x"]))]).is_ok());
    }

    #[test]
    fn folded_duplicate_identities_refuse_both_orders() {
        for twin in [
            "POWER_SLEEP",
            "power-sleep",
            "\u{ff50}ower.sleep",
            "\u{24c5}ower.sleep",
            "powe\u{0301}r.sleep",
            "power\u{200b}.sleep",
            "\u{0440}ower.sleep",
            "p\u{00f6}wer.sleep",
        ] {
            for steps in [
                vec![
                    ApplyStep::new(plan("power.sleep", &["tool", "a"])),
                    ApplyStep::new(plan(twin, &["tool", "b"])),
                ],
                vec![
                    ApplyStep::new(plan(twin, &["tool", "b"])),
                    ApplyStep::new(plan("power.sleep", &["tool", "a"])),
                ],
            ] {
                assert!(
                    matches!(
                        order_steps(&steps),
                        Err(BatchError::DuplicateId(_)) | Err(BatchError::InvalidIdentity(_))
                    ),
                    "folded twin {twin:?} granted"
                );
            }
        }
    }

    #[test]
    fn credential_argv_refused_benign_twins_exact() {
        for argv in [
            &["tool", "password=hunter2secret"][..],
            &["tool", "--password", "hunter2secret"][..],
            &["tool", "wifi-password", "hunter2secret"][..],
            &["tool", "https://alice:hunter2secret@example.invalid"][..],
            &["tool", "token", "hunter2secret"][..],
        ] {
            let steps = vec![ApplyStep::new(plan("a", argv))];
            let runner = MockRunner::new().on(argv, CommandOutput::ok(""));
            let result = run_batch(&runner, &steps, BatchOptions::default(), NO_VERIFY);
            assert!(
                matches!(result, Err(BatchError::CredentialMaterial("a"))),
                "credential argv {argv:?} granted: {result:?}"
            );
            assert!(runner.calls().is_empty(), "executor saw credential argv");
            // Debug never echoes the credential either.
            assert!(!format!("{:?}", steps[0]).contains("hunter2secret"));
        }
        // The shared credential-name judgement: standard names
        // the finite list missed, plural/digit/compound
        // neighbours, in split and assignment argv form. The
        // executor sees none of them.
        for name in [
            "pin",
            "pass",
            "pwd",
            "auth",
            "session",
            "session-id",
            "sessionid",
            "cookie",
            "passwords",
            "pass2",
            "pwd2",
            "otp2",
            "sessions",
            "auth-code",
            "verification-code",
            "seed-phrase",
            "mnemonic",
            "mfa",
            "2fa",
            "ssh-key",
            "key-store",
            "userpwd",
            "basic",
        ] {
            for argv in [
                vec![
                    "tool".to_string(),
                    format!("--{name}"),
                    "hunter2secret".into(),
                ],
                vec!["tool".to_string(), format!("{name}=hunter2secret")],
            ] {
                let argv_refs: Vec<&str> = argv.iter().map(String::as_str).collect();
                let steps = vec![ApplyStep::new(plan("a", &argv_refs))];
                let runner = MockRunner::new().on(&argv_refs, CommandOutput::ok(""));
                let result = run_batch(&runner, &steps, BatchOptions::default(), NO_VERIFY);
                assert!(
                    matches!(result, Err(BatchError::CredentialMaterial("a"))),
                    "credential argv {argv:?} granted: {result:?}"
                );
                assert!(runner.calls().is_empty(), "executor saw credential argv");
                assert!(!format!("{:?}", steps[0]).contains("hunter2secret"));
            }
            for echo in [
                format!("{name}=hunter2secret"),
                format!("{name} hunter2secret"),
            ] {
                let rendered = bounded_echo(&echo);
                assert!(
                    !rendered.contains("hunter2secret") && rendered.contains("[redacted]"),
                    "{echo:?} echoed: {rendered}"
                );
            }
        }
        for argv in [
            &["tool", "--pass%77ord", "hunter2secret"][..],
            &["tool", "--pin", "-hunter2secret"][..],
            &["tool", "--session-id", "-hunter2secret"][..],
        ] {
            let steps = vec![ApplyStep::new(plan("a", argv))];
            let runner = MockRunner::new().on(argv, CommandOutput::ok(""));
            assert!(matches!(
                run_batch(&runner, &steps, BatchOptions::default(), NO_VERIFY),
                Err(BatchError::CredentialMaterial("a"))
            ));
            assert!(runner.calls().is_empty(), "executor saw credential argv");
        }
        // Benign topic compounds grant as argv and echo exact.
        for argv in [
            &["tool", "--keyboard", "layout"][..],
            &["tool", "--author", "name"][..],
            &["tool", "--tokenizer", "layout"][..],
            &["tool", "--secretary", "alice"][..],
            &["tool", "--session-timeout", "30"][..],
            &["tool", "--cookie-banner", "shown"][..],
            &["tool", "--auth-settings", "enabled"][..],
            &["tool", "--key-feature", "list"][..],
            &["tool", "--pass-through", "west"][..],
            &["tool", "--pin-drop", "location"][..],
            &["tool", "--require-password", "true"][..],
            &["tool", "--password", "--help"][..],
        ] {
            assert!(
                order_steps(&[ApplyStep::new(plan("a", argv))]).is_ok(),
                "benign argv {argv:?} refused"
            );
        }
        for benign in [
            "keyboard.layout",
            "author.name",
            "tokenizer",
            "secretary",
            "session timeout",
            "cookie banner",
            "auth settings",
            "key feature",
            "pass through",
            "pin drop",
            "passwords are hashed",
            "require-password true",
        ] {
            assert_eq!(bounded_echo(benign), benign);
        }
        for echo in [
            "authorization: Bearer hunter2secret",
            "authorization: Basic hunter2secret",
            "cookie: session hunter2secret",
            "session cookie hunter2secret",
            "password correct horse hunter2secret",
            "basic hunter2secret",
            "basic settings",
        ] {
            let rendered = bounded_echo(echo);
            if echo == "basic settings" {
                assert_eq!(rendered, echo);
            } else {
                assert!(
                    !rendered.contains("hunter2secret") && rendered.contains("[redacted]"),
                    "{echo:?} echoed: {rendered}"
                );
            }
        }
        for echo in [
            "pass%77ord=hunter2secret",
            "pass%2577ord=hunter2secret",
            "pass&#119;ord=hunter2secret",
            "password%20hunter2secret",
            "password&#61;hunter2secret",
            "pin%3Dhunter2secret",
            "session%2Did=hunter2secret",
        ] {
            let rendered = bounded_echo(echo);
            assert!(
                !rendered.contains("hunter2secret") && rendered.contains("[redacted]"),
                "{echo:?} echoed: {rendered}"
            );
        }
        assert_eq!(bounded_echo("passage=west"), "passage=west");
        assert_eq!(bounded_echo("cookie recipe"), "cookie recipe");
        assert_eq!(bounded_echo("session count=3"), "session count=3");
        // Malformed multibyte entity shield in argv and echo:
        // char-boundary judgement, never a panic, split and
        // assignment forms refuse with the executor seeing
        // nothing; benign shield twins grant and echo exact.
        for argv in [
            vec![
                "tool".to_string(),
                "--pass&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}".into(),
                "hunter2secret".into(),
            ],
            vec![
                "tool".to_string(),
                "pass&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}=hunter2secret".into(),
            ],
            vec![
                "tool".to_string(),
                "--pa&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}ss".into(),
                "hunter2secret".into(),
            ],
        ] {
            let argv_refs: Vec<&str> = argv.iter().map(String::as_str).collect();
            let steps = vec![ApplyStep::new(plan("a", &argv_refs))];
            let runner = MockRunner::new().on(&argv_refs, CommandOutput::ok(""));
            assert!(matches!(
                run_batch(&runner, &steps, BatchOptions::default(), NO_VERIFY),
                Err(BatchError::CredentialMaterial("a"))
            ));
            assert!(runner.calls().is_empty(), "executor saw credential argv");
            assert!(!format!("{:?}", steps[0]).contains("hunter2secret"));
        }
        assert!(order_steps(&[ApplyStep::new(plan(
            "a",
            &[
                "tool",
                "--passage&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}",
                "west"
            ],
        ))])
        .is_ok());
        for echo in [
            "pass&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}=hunter2secret",
            "pa&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}ss hunter2secret",
        ] {
            let rendered = bounded_echo(echo);
            assert!(
                !rendered.contains("hunter2secret") && rendered.contains("[redacted]"),
                "{echo:?} echoed: {rendered}"
            );
        }
        assert_eq!(
            bounded_echo("passage&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}=west"),
            "passage&#\u{20ac}\u{20ac}\u{20ac}\u{20ac}=west"
        );
        // Benign twins: boolean password policy, label text.
        let mut benign = plan(
            "accounts.require_password_on_wake",
            &[
                "gsettings",
                "set",
                "org.example",
                "require-password",
                "true",
            ],
        );
        benign.label = "Require password on wake".into();
        let steps = vec![ApplyStep::new(benign)];
        let runner = MockRunner::new()
            .on(
                &[
                    "gsettings",
                    "set",
                    "org.example",
                    "require-password",
                    "true",
                ],
                CommandOutput::ok(""),
            )
            .on(
                &["gsettings", "get", "org.example", "require-password"],
                CommandOutput::ok("true\n"),
            );
        let report = run_batch(&runner, &steps, BatchOptions::default(), NO_VERIFY).unwrap();
        assert!(report.all_applied());
        assert_eq!(report.steps[0].label, "Require password on wake");
        assert_eq!(bounded_echo("password=true"), "password=true");
        assert_eq!(bounded_echo("password manager"), "password manager");
        assert_eq!(
            bounded_echo("password=hunter2secret"),
            "password=[redacted]"
        );
    }

    #[test]
    fn plan_budgets_and_hostile_argv_refuse() {
        // Flood token, invisible token, alternative flood,
        // dependency flood: all refuse before execution.
        let flood = "x".repeat(MAX_ARGV_TOKEN_BYTES + 1);
        let mut p = plan("a", &["tool"]);
        p.alternatives[0].1[0].push(flood);
        assert!(matches!(
            order_steps(&[ApplyStep::new(p)]),
            Err(BatchError::PlanTooLarge("a"))
        ));
        let p = plan("a", &["tool", "x\u{200b}y"]);
        assert!(order_steps(&[ApplyStep::new(p)]).is_err());
        let mut p = plan("a", &["tool", "x"]);
        p.alternatives = (0..=MAX_ALTERNATIVES)
            .map(|_| ("tool", vec![vec!["tool".into()]]))
            .collect();
        assert!(order_steps(&[ApplyStep::new(p)]).is_err());
        let mut step = ApplyStep::new(plan("a", &["tool", "x"]));
        step.depends_on = vec!["b"; MAX_DEPENDS_ON + 1];
        assert!(matches!(
            order_steps(&[step]),
            Err(BatchError::TooManyDependencies("a"))
        ));
        // Empty/invisible verify keys never verify.
        for key in ["", "\u{200b}", "password=hunter2secret"] {
            let step = ApplyStep::new(plan("a", &["tool", "x"])).verify(key);
            assert!(order_steps(&[step]).is_err(), "verify key {key:?} granted");
        }
        let step = ApplyStep::new(plan("a", &["tool", "x"])).verify("volume=60");
        assert!(order_steps(&[step]).is_ok());
    }

    #[test]
    fn bounded_debug_display_labels_and_rows() {
        let flood = format!("password=hunter2secret {}", "x".repeat(100_000));
        let outcome = StepOutcome::StoredOnly {
            reason: flood.clone(),
        };
        for rendered in [format!("{outcome:?}"), outcome.label()] {
            assert!(rendered.len() < 600, "unbounded render: {}", rendered.len());
            assert!(!rendered.contains("hunter2secret"));
            assert!(rendered.contains("bytes"), "{rendered}");
        }
        let error = BatchError::DependencyCycle(vec!["a"; 10_000]);
        assert!(format!("{error}").len() < 400);
        assert!(format!("{error:?}").len() < 400);
        // Forged report flood: bounded Debug/summary, never
        // all-applied.
        let report = BatchReport {
            steps: (0..10_000)
                .map(|_| StepReport {
                    id: "a",
                    label: flood.clone(),
                    outcome: StepOutcome::Applied {
                        via: "tool",
                        verified: true,
                    },
                })
                .collect(),
            dry_run: false,
        };
        assert!(format!("{report:?}").len() < 4_000);
        assert!(report.summary().contains("report truncated"));
        assert!(!report.all_applied());
        assert_eq!(report.applied_count(), MAX_REPORT_SCAN);
        // Benign renders exact.
        assert_eq!(
            StepOutcome::StoredOnly {
                reason: "no backend".into()
            }
            .label(),
            "stored only (no backend)"
        );
    }

    #[test]
    fn read_back_garbage_states_and_strict_numerics_derive_nothing() {
        for argv in [
            &["bluetoothctl", "discoverable", "garbage"][..],
            &[
                "defaults",
                "write",
                "com.example",
                "Key",
                "-bool",
                "garbage",
            ][..],
            &["powerprofilesctl", "set", "garbage"][..],
            &["nmcli", "radio", "wifi", "garbage"][..],
            &["blueutil", "--power", "2"][..],
            &["xset", "dpms", "a", "b", "c"][..],
            &["pmset", "-a", "sleep", "-5"][..],
            &["pmset", "-a", "sleep", "999999"][..],
            &["gsettings", "set", "org.example", "key\u{200b}", "1"][..],
            &["tool", "password=hunter2secret"][..],
        ] {
            let p = plan("x", argv);
            assert!(
                read_back_checks(&p, "tool").is_empty(),
                "garbage argv {argv:?} derived a check"
            );
        }
        for bad in ["+60%", "6e-1", "NaN", ".6", "60 %", "150%", "-5%", "inf"] {
            assert_eq!(parse_written_pct(bad), None, "{bad}");
        }
        assert_eq!(parse_written_pct("60%"), Some(60));
        assert_eq!(parse_written_pct("0.60"), Some(60));
        // Benign derivation exact.
        let p = plan(
            "x",
            &[
                "gsettings",
                "set",
                "org.example",
                "idle-delay",
                "uint32 600",
            ],
        );
        let checks = read_back_checks(&p, "tool");
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].expect, ReadBackExpect::Exact("600".into()));
    }

    #[test]
    fn read_back_stdout_invisible_or_flood_never_verifies() {
        let p = plan(
            "x",
            &["gsettings", "set", "org.example", "idle-delay", "600"],
        );
        for stdout in [
            "600\u{200b}\n".to_string(),
            "600\u{2800}\n".to_string(),
            format!("600{}\n", " ".repeat(MAX_READBACK_STDOUT_BYTES)),
        ] {
            let runner = MockRunner::new().on(
                &["gsettings", "get", "org.example", "idle-delay"],
                CommandOutput::ok(&stdout),
            );
            let outcome = verify_plan(&runner, &p, "tool");
            assert!(
                matches!(outcome, VerifyOutcome::Mismatch { .. }),
                "hostile stdout verified: {outcome:?}"
            );
            assert!(format!("{outcome:?}").len() < 600);
        }
        let runner = MockRunner::new().on(
            &["gsettings", "get", "org.example", "idle-delay"],
            CommandOutput::ok("uint32 600\n"),
        );
        assert_eq!(
            verify_plan(&runner, &p, "tool"),
            VerifyOutcome::Verified { checks: 1 }
        );
        assert_ne!(normalize_scalar("true\u{200b}"), "true");
        assert_eq!(normalize_scalar("uint32 600\n"), "600");
    }

    #[test]
    fn folded_config_keys_tombstone_both_orders() {
        let snap = Snapshot::default();
        let old = Settings::default();
        let new = Settings::default();
        for respelled in [
            "PRIVACY.LOCATION",
            "privacy_location",
            "privacy\u{200b}.location",
            "\u{ff50}rivacy.location",
            "privacy.loc\u{00e4}tion",
        ] {
            for changed in [
                vec!["privacy.location".to_string(), respelled.to_string()],
                vec![respelled.to_string(), "privacy.location".to_string()],
                vec![respelled.to_string()],
            ] {
                let (steps, unplannable) = steps_for_config_change(&snap, &old, &new, &changed);
                assert!(
                    steps.iter().all(|s| s.id() != "privacy.location"),
                    "respelled {respelled:?} granted a step"
                );
                assert!(
                    unplannable.iter().any(|(id, _)| *id == "privacy.location"),
                    "respelled {respelled:?} vanished: {unplannable:?}"
                );
            }
        }
        // Invisible padding cannot shield a restrictive key.
        let padded = format!("{}privacy.location", "\u{200b}".repeat(100_000));
        let (steps, unplannable) =
            steps_for_config_change(&snap, &old, &new, &["privacy.location".to_string(), padded]);
        assert!(steps.is_empty());
        assert!(unplannable.iter().any(|(id, _)| *id == "privacy.location"));
        // Exact key alone still plans (benign twin).
        let (steps, unplannable) =
            steps_for_config_change(&snap, &old, &new, &["privacy.location".to_string()]);
        assert_eq!(steps.len() + unplannable.len(), 1);
        // Exact-spelling lookups never grant respellings.
        assert_eq!(row_id_for_config_key("PRIVACY.LOCATION"), None);
        assert_eq!(host_module_for_config_key("PRIVACY.CAMERA"), None);
    }

    #[test]
    fn folded_host_keys_tombstone_both_orders_and_budget_resets() {
        let snap = Snapshot::default();
        let old = Settings::default();
        let new = Settings::default();
        let cfg = foundation::Config::new();
        for changed in [
            vec!["privacy.camera".to_string(), "PRIVACY_CAMERA".to_string()],
            vec!["PRIVACY_CAMERA".to_string(), "privacy.camera".to_string()],
        ] {
            let runner = MockRunner::new();
            let report = run_config_change_batch_with_cfg(
                &runner,
                &snap,
                &old,
                &new,
                &changed,
                BatchOptions {
                    confirmed: true,
                    policy: FailurePolicy::BestEffort,
                    ..Default::default()
                },
                &cfg,
            )
            .unwrap();
            let host = report
                .steps
                .iter()
                .find(|s| s.id == "host.privacy_security")
                .expect("host step reported");
            assert!(
                matches!(host.outcome, StepOutcome::StoredOnly { .. }),
                "folded host twin granted: {:?}",
                host.outcome
            );
            assert!(runner.calls().is_empty());
        }
        // Aggregate budget: restrictive reset, sentinel reported.
        let changed: Vec<String> = (0..=MAX_CHANGED_KEYS)
            .map(|i| format!("unknown.key{i}"))
            .collect();
        let (steps, unplannable) = steps_for_config_change(&snap, &old, &new, &changed);
        assert!(steps.is_empty());
        assert!(unplannable.iter().any(|(id, _)| *id == "config.change"));
    }

    #[test]
    fn journal_duplicates_malformed_and_serializer_tighten() {
        // Exact duplicates merge most-restrictive, both orders.
        for text in [
            "100\tstep.a\tapplied\n100\tstep.a\tstored\n",
            "100\tstep.a\tstored\n100\tstep.a\tapplied\n",
        ] {
            let journal = ApplyJournal::from_text(text);
            assert_eq!(journal.last_outcome("step.a"), Some("stored"), "{text:?}");
            assert_eq!(journal.entries.len(), 1);
        }
        // Malformed duplicates tombstone, never leave applied.
        for text in [
            "100\tstep.a\tapplied\n100\tstep.a\tApplied\n",
            "100\tstep.a\tapplied\n100\tstep.a\tapplied\tjunk\n",
            "100\tstep.a\tapplied\n100\tstep.a\u{200b}\tapplied\n",
            "100\tstep.a\tapplied\nbogus\tstep.a\tapplied\n",
        ] {
            let journal = ApplyJournal::from_text(text);
            assert_eq!(journal.last_outcome("step.a"), Some("not-run"), "{text:?}");
        }
        // Malformed duplicate before its exact twin (same
        // epoch) tombstones in that order too.
        let journal = ApplyJournal::from_text("100\tstep.a\tApplied\n100\tstep.a\tapplied\n");
        assert_eq!(journal.last_outcome("step.a"), Some("not-run"));
        // Benign round-trip exact; forged serializer bounded,
        // injection-proof, reparses to the tightened state.
        let benign = ApplyJournal::from_text("100\tstep.a\tapplied\n101\tstep.b\tstored\n");
        assert_eq!(ApplyJournal::from_text(&benign.to_text()), benign);
        let forged = ApplyJournal {
            entries: (0..10_000)
                .map(|i| JournalEntry {
                    at_unix: i,
                    step_id: if i % 2 == 0 {
                        "step.a".into()
                    } else {
                        "bad\t999\tstep.b\tapplied".into()
                    },
                    code: "applied",
                })
                .collect(),
        };
        let text = forged.to_text();
        assert!(text.lines().count() <= MAX_JOURNAL_ENTRIES);
        let back = ApplyJournal::from_text(&text);
        assert_eq!(back.last_outcome("step.b"), None);
        assert_eq!(back.to_text(), text);
        assert!(format!("{forged:?}").len() < 4_000);
        // Oversized journal text restrictive-resets unscanned.
        let flood = "x".repeat(MAX_JOURNAL_TEXT_BYTES + 1);
        assert!(ApplyJournal::from_text(&flood).entries.is_empty());
        // Forged code never serves as an outcome.
        let forged = ApplyJournal {
            entries: vec![JournalEntry {
                at_unix: 1,
                step_id: "step.a".into(),
                code: "password=hunter2secret",
            }],
        };
        assert_eq!(forged.last_outcome("step.a"), None);
        assert!(!format!("{forged:?}").contains("hunter2secret"));
    }

    #[test]
    fn journal_record_merges_duplicates_and_bounds() {
        let report = BatchReport {
            steps: vec![
                StepReport {
                    id: "step.a",
                    label: "a".into(),
                    outcome: StepOutcome::Applied {
                        via: "tool",
                        verified: true,
                    },
                },
                StepReport {
                    id: "step.a",
                    label: "a".into(),
                    outcome: StepOutcome::StoredOnly {
                        reason: "no backend".into(),
                    },
                },
            ],
            dry_run: false,
        };
        let mut journal = ApplyJournal::default();
        journal.record(&report, 100);
        assert_eq!(journal.entries.len(), 1);
        assert_eq!(journal.last_outcome("step.a"), Some("stored"));
        // Numeric extremes: negative epoch records nothing.
        let mut journal = ApplyJournal::default();
        journal.record(&report, i64::MIN);
        assert!(journal.entries.is_empty());
    }
}
