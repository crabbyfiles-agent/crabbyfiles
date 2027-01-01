//! Settings complete-OS depth: File Explorer Options —
//! folder options model.
//!
//! The classic Folder Options dialog controls hidden and
//! system file visibility, extensions, click behaviour,
//! panes, search scope, Quick Access contents, the default
//! open location, and per-folder view memory. This module is
//! the pure model: the option set with safe defaults, a
//! bounded most-recently-used folder view memory, validation,
//! and bounded text serialization. It performs no I/O and
//! never lists a directory — the file manager backend
//! supplies real paths and honours these options; the model
//! never invents folders or file state.

pub const MAX_FOLDER_VIEWS: usize = 128;
pub const MAX_PATH_LEN: usize = 1024;
pub const MAX_TEXT_BYTES: usize = 256 * 1024;

/// Owed verification, named in every bundle report: real-hardware
/// Explorer Options smoke on Windows/macOS/Linux (hidden/protected
/// visibility, extensions, click policy, panes, Quick Access,
/// search scope, per-folder view recall). Owner: chief/hardware.
/// Not claimed done.
pub const TESTING_BACKLOG_OWED: &str =
    "real-hardware Explorer Options smoke on Windows/macOS/Linux; owner chief/hardware; not claimed done";

/// Aggregate config budgets, judged before per-line folding,
/// scanning, or cloning. Exhaustion fails closed to the
/// restrictive posture, so a flood cannot shield a permissive
/// value parsed before it or a restrictive key after it.
const MAX_CONFIG_LINES: usize = 8192;
const MAX_CONFIG_LINE_BYTES: usize = 4096;
const MAX_CLAIMED_FOLDER_VIEWS: usize = 2048;
const MAX_CLAIMED_FOLDER_BYTES: usize = 128 * 1024;
/// Bounded scan of a forged over-cap entry list (serializer,
/// recall): entries past the scan are not served or exported.
const MAX_ENTRY_SCAN: usize = 4096;

/// Unicode general category Cf (format) characters, by range.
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
/// selectors (including the supplement inside the Tags block),
/// Tags (whole U+E0000..=U+E0FFF), alphanumeric fillers
/// (U+115F/U+1160/U+3164/U+FFA0), Braille blank U+2800, Khmer
/// inherent vowels, Mongolian free variation selectors,
/// grapheme joiner, unassigned Specials, and Zl/Zp separators.
/// A path or identity carrying any of these is refused, never
/// sanitized into a look-alike.
pub fn is_invisible_char(c: char) -> bool {
    is_format_char(c)
        || matches!(c,
            '\u{034f}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180d}'
            | '\u{180f}'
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

fn is_combining_mark(c: char) -> bool {
    matches!(c,
        '\u{0300}'..='\u{036f}'
        | '\u{1ab0}'..='\u{1aff}'
        | '\u{1dc0}'..='\u{1dff}'
        | '\u{20d0}'..='\u{20ff}'
        | '\u{fe20}'..='\u{fe2f}'
    )
}

/// At least one genuinely visible character: not whitespace,
/// control, invisible, or a lone combining mark. Caller judges
/// length first when the input may be a flood.
fn has_visible_char(text: &str) -> bool {
    text.chars().any(|c| {
        !c.is_whitespace() && !c.is_control() && !is_invisible_char(c) && !is_combining_mark(c)
    })
}

fn tail_hash(bytes: &[u8]) -> u64 {
    // Hash only bounded head/tail material plus length, so
    // distinct floods stay distinct without scanning a flood.
    let mut hash: u64 = 0xcbf29ce484222325;
    let head = &bytes[..bytes.len().min(256)];
    let tail = &bytes[bytes.len().saturating_sub(256)..];
    for b in head
        .iter()
        .chain(tail.iter())
        .copied()
        .chain((bytes.len() as u64).to_le_bytes())
    {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Render at most `max_chars` clean chars for Debug/Display/log
/// sinks. Benign in-cap text is exact (credential assignments
/// redacted, see `redact_credentials`); overflow keeps a bounded
/// head, the true byte length, and a tail hash. Control and
/// invisible material in the head is escaped, never echoed raw.
/// Judged from a bounded prefix only.
fn bounded_render(text: &str, max_chars: usize) -> String {
    let mut count = 0usize;
    let mut clean = true;
    for c in text.chars().take(max_chars.saturating_add(1)) {
        count += 1;
        if c.is_control() || is_invisible_char(c) {
            clean = false;
        }
    }
    if clean && count <= max_chars {
        return redact_credentials(text);
    }
    let head_chars = (max_chars / 2).max(8);
    let raw_head: String = text.chars().take(head_chars).collect();
    let redacted = redact_credentials(&raw_head);
    let mut head = String::new();
    for c in redacted.chars() {
        if c.is_control() || is_invisible_char(c) {
            head.push_str(&format!("\\u{{{:04x}}}", c as u32));
        } else {
            head.push(c);
        }
    }
    format!(
        "{head}...({} bytes, {:016x})",
        text.len(),
        tail_hash(text.as_bytes())
    )
}

/// Redact credential material in rendered path/error text.
/// Judged on the already-bounded prefix the caller passes, so a
/// secret past the head is never echoed at all. A key is
/// credential material by segment identity, not by merely
/// starting with a needle: benign secretary/tokenizer/pinpoint/
/// author/passage/monkey/barcode assignments and
/// password-policy/cookie-recipe/session-count labels stay
/// exact. Credential-key assignments (segment-exact, compound
/// `api-key`/`access_token`, glued `mytoken`, plural or
/// digit-suffixed), bearer/basic markers, and URL userinfo have
/// their value replaced; the label stays visible. Invisible,
/// combining, and fullwidth material inside a key judges like
/// its literal twin, as do percent-encoded `=`/`:` joiners.
fn redact_credentials(text: &str) -> String {
    const STRONG: [&str; 20] = [
        "password",
        "passwd",
        "passphrase",
        "passcode",
        "passkey",
        "pincode",
        "otpcode",
        "authcode",
        "recoverycode",
        "credential",
        "credentials",
        "authorization",
        "secret",
        "token",
        "mnemonic",
        "apikey",
        "keystore",
        "keypair",
        "oauth",
        "sessionid",
    ];
    const WEAK: [&str; 10] = [
        "pass", "cookie", "session", "otp", "pin", "pwd", "auth", "key", "mfa", "2fa",
    ];
    const TOPIC: [&str; 16] = [
        "policy", "policies", "rules", "count", "menu", "status", "settings", "recipe", "recipes",
        "guide", "help", "info", "page", "expiry", "timeout", "limit",
    ];
    const MATERIAL: [&str; 21] = [
        "hash", "value", "key", "code", "token", "secret", "id", "data", "field", "header",
        "digest", "salt", "cookie", "session", "entry", "material", "store", "pair", "ring",
        "file", "phrase",
    ];
    fn fold_char(c: char) -> Option<char> {
        let c = match c {
            '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
            _ => c,
        };
        c.is_ascii_alphanumeric().then(|| c.to_ascii_lowercase())
    }
    fn base_form(k: &str) -> &str {
        let no_digits = k.trim_end_matches(|c: char| c.is_ascii_digit());
        let base = if no_digits.len() < k.len() && !no_digits.is_empty() {
            no_digits
        } else {
            k
        };
        if base.ends_with('s') && !base.ends_with("ss") {
            &base[..base.len() - 1]
        } else {
            base
        }
    }
    fn glued_credential(word: &str) -> bool {
        // Glued compound ending in a long needle, or in
        // key/code/phrase over a credential stem. Ordinary
        // bearers (monkey, hockey, barcode, zipcode,
        // catchphrase, keyboard) stand.
        const LONG: [&str; 12] = [
            "password",
            "passwd",
            "passphrase",
            "passcode",
            "passkey",
            "secret",
            "token",
            "credential",
            "authorization",
            "cookie",
            "session",
            "apikey",
        ];
        if LONG
            .iter()
            .any(|n| word.len() > n.len() && word.ends_with(n))
        {
            return true;
        }
        for suffix in ["key", "code", "phrase", "id"] {
            if let Some(stem) = word.strip_suffix(suffix) {
                if matches!(
                    stem,
                    "ssh"
                        | "gpg"
                        | "pgp"
                        | "encryption"
                        | "signing"
                        | "master"
                        | "access"
                        | "secret"
                        | "private"
                        | "public"
                        | "auth"
                        | "recovery"
                        | "verification"
                        | "reset"
                        | "backup"
                        | "seed"
                        | "pass"
                        | "pin"
                        | "otp"
                        | "session"
                        | "cookie"
                        | "token"
                        | "credential"
                ) {
                    return true;
                }
            }
        }
        false
    }
    // Word runs over folded alphanumerics; invisible/combining
    // material inside a run is folded out for judgement but the
    // run still spans it in the original text.
    #[derive(Clone)]
    struct Word {
        start: usize,
        end: usize,
        folded: String,
    }
    let bytes = text.as_bytes();
    // Percent-encoded ASCII alphanumeric judges like its literal
    // twin inside a key (%74oken judges as token).
    let pct_fold = |at: usize| -> Option<char> {
        if at + 2 >= text.len() || bytes[at] != b'%' {
            return None;
        }
        let hex = |b: u8| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        };
        let value = hex(bytes[at + 1])? * 16 + hex(bytes[at + 2])?;
        fold_char(char::from(value))
    };
    let mut words: Vec<Word> = Vec::new();
    let mut i = 0usize;
    while i < text.len() {
        let c = text[i..].chars().next().unwrap_or('\0');
        if fold_char(c).is_some() || pct_fold(i).is_some() {
            let start = i;
            let mut folded = String::new();
            while i < text.len() {
                let c = text[i..].chars().next().unwrap_or('\0');
                if let Some(f) = pct_fold(i) {
                    folded.push(f);
                    i += 3;
                } else if let Some(f) = fold_char(c) {
                    folded.push(f);
                    i += c.len_utf8();
                } else if (is_invisible_char(c) || is_combining_mark(c))
                    && text[i + c.len_utf8()..]
                        .chars()
                        .next()
                        .is_some_and(|n| fold_char(n).is_some())
                {
                    i += c.len_utf8();
                } else {
                    break;
                }
            }
            words.push(Word {
                start,
                end: i,
                folded,
            });
        } else {
            i += c.len_utf8();
        }
    }
    // Byte ranges of secret values to replace.
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let value_span = |from: usize| -> Option<(usize, usize)> {
        let mut j = from;
        while j < text.len() && matches!(bytes[j], b' ' | b'\t') {
            j += 1;
        }
        let quote = if j < text.len() && matches!(bytes[j], b'"' | b'\'') {
            let q = bytes[j];
            j += 1;
            Some(q)
        } else {
            None
        };
        let start = j;
        if let Some(q) = quote {
            while j < text.len() && bytes[j] != q {
                j += 1;
            }
            return (j > start).then_some((start, j));
        }
        while j < text.len() {
            let c = text[j..].chars().next().unwrap_or('\0');
            if matches!(
                c,
                '/' | '\\' | ';' | ',' | ']' | ')' | '}' | '"' | '\'' | '<' | '>' | '\n' | '\r'
            ) {
                break;
            }
            j += c.len_utf8();
        }
        while j > start && matches!(bytes[j - 1], b' ' | b'\t') {
            j -= 1;
        }
        (j > start).then_some((start, j))
    };
    // URL userinfo: scheme://user:pass@host or //user:pass@host.
    {
        let mut search = 0usize;
        while let Some(pos) = text[search..].find("//") {
            let auth_start = search + pos + 2;
            let auth_end = text[auth_start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
                .map_or(text.len(), |e| auth_start + e);
            let authority = &text[auth_start..auth_end];
            let colon = authority
                .find(':')
                .map(|c| (c, 1))
                .or_else(|| authority.find("%3A").map(|c| (c, 3)))
                .or_else(|| authority.find("%3a").map(|c| (c, 3)));
            if let (Some((colon, colon_len)), Some(at)) = (colon, authority.rfind('@')) {
                if colon + colon_len < at {
                    spans.push((auth_start + colon + colon_len, auth_start + at));
                }
            }
            search = auth_end.max(auth_start);
            if search >= text.len() {
                break;
            }
        }
    }
    for (wi, word) in words.iter().enumerate() {
        let base = base_form(&word.folded);
        // Bearer/basic marker: the following word is the secret.
        if matches!(base, "bearer" | "basic") {
            if let Some(next) = words.get(wi + 1) {
                let between = &text[word.end..next.start];
                if between
                    .chars()
                    .all(|c| c.is_whitespace() || c == ':' || is_invisible_char(c))
                {
                    if let Some(span) = value_span(next.start) {
                        spans.push(span);
                    }
                }
            }
            continue;
        }
        // Label segments: consecutive words joined by one
        // separator character, ending at this word.
        let mut segments: Vec<&str> = vec![base];
        let mut k = wi;
        while k > 0 {
            let prev = &words[k - 1];
            let between = &text[prev.end..words[k].start];
            let mut chars = between.chars();
            let joined = (matches!(chars.next(), Some('-' | '_' | '.')) && chars.next().is_none())
                || between == " ";
            if !joined {
                break;
            }
            segments.push(base_form(&prev.folded));
            k -= 1;
        }
        segments.reverse();
        let last = segments[segments.len() - 1];
        let concat: String = segments.concat();
        let credential = if TOPIC.contains(&last) && segments.len() > 1 {
            false
        } else if STRONG.contains(&last) || WEAK.contains(&last) {
            true
        } else if glued_credential(base) {
            true
        } else if segments.len() > 1
            && (STRONG.contains(&concat.as_str())
                || WEAK.contains(&concat.as_str())
                || glued_credential(&concat))
        {
            // Split label judges like its glued twin:
            // pass-word, pass word, api key, seed phrase.
            true
        } else if segments.len() > 1 {
            // Strong segment before a material segment
            // (password-hash), or weak segment before one
            // (cookie-value, session-id); a topic segment
            // after either keeps the label benign.
            segments[..segments.len() - 1]
                .iter()
                .any(|seg| (STRONG.contains(seg) || WEAK.contains(seg)) && MATERIAL.contains(&last))
        } else {
            false
        };
        if !credential {
            continue;
        }
        // Assignment joiner after the label: `=`, `:`, a
        // percent-encoded or fullwidth twin, optionally
        // quoted/spaced/invisible-padded; or a whitespace-joined
        // value whose next word is not a topic word
        // (password policy stays exact).
        let mut j = word.end;
        while j < text.len() {
            let c = text[j..].chars().next().unwrap_or('\0');
            if matches!(c, ' ' | '\t' | '"' | '\'') || is_invisible_char(c) {
                j += c.len_utf8();
            } else {
                break;
            }
        }
        let joiner_len = if j < text.len() && matches!(bytes[j], b'=' | b':') {
            Some(1)
        } else if j + 2 < text.len()
            && bytes[j] == b'%'
            && bytes[j + 1] == b'3'
            && matches!(bytes[j + 2], b'D' | b'd' | b'A' | b'a')
        {
            Some(3)
        } else if text[j..].starts_with('\u{ff1d}') || text[j..].starts_with('\u{ff1a}') {
            Some(3)
        } else {
            None
        };
        if let Some(len) = joiner_len {
            if let Some(span) = value_span(j + len) {
                spans.push(span);
            }
        } else if j > word.end {
            if let Some(next) = words.get(wi + 1) {
                if next.start == j && !TOPIC.contains(&base_form(&next.folded)) {
                    if let Some(span) = value_span(next.start) {
                        spans.push(span);
                    }
                }
            }
        }
    }
    if spans.is_empty() {
        return text.to_string();
    }
    spans.sort_unstable();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    for (start, end) in spans {
        if start < cursor {
            continue;
        }
        out.push_str(&text[cursor..start]);
        out.push_str("[redacted]");
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DefaultOpenLocation {
    QuickAccess,
    ThisPc,
}

impl DefaultOpenLocation {
    pub fn slug(self) -> &'static str {
        match self {
            DefaultOpenLocation::QuickAccess => "quick-access",
            DefaultOpenLocation::ThisPc => "this-pc",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            DefaultOpenLocation::QuickAccess => "Quick Access",
            DefaultOpenLocation::ThisPc => "This PC",
        }
    }
    pub fn from_slug(s: &str) -> Option<DefaultOpenLocation> {
        match s {
            "quick-access" => Some(DefaultOpenLocation::QuickAccess),
            "this-pc" => Some(DefaultOpenLocation::ThisPc),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderViewMode {
    Icons,
    List,
    Details,
    Tiles,
}

impl FolderViewMode {
    pub fn slug(self) -> &'static str {
        match self {
            FolderViewMode::Icons => "icons",
            FolderViewMode::List => "list",
            FolderViewMode::Details => "details",
            FolderViewMode::Tiles => "tiles",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            FolderViewMode::Icons => "Icons",
            FolderViewMode::List => "List",
            FolderViewMode::Details => "Details",
            FolderViewMode::Tiles => "Tiles",
        }
    }
    pub fn from_slug(s: &str) -> Option<FolderViewMode> {
        match s {
            "icons" => Some(FolderViewMode::Icons),
            "list" => Some(FolderViewMode::List),
            "details" => Some(FolderViewMode::Details),
            "tiles" => Some(FolderViewMode::Tiles),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortKey {
    Name,
    DateModified,
    Size,
    Type,
}

impl SortKey {
    pub fn slug(self) -> &'static str {
        match self {
            SortKey::Name => "name",
            SortKey::DateModified => "date-modified",
            SortKey::Size => "size",
            SortKey::Type => "type",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            SortKey::Name => "Name",
            SortKey::DateModified => "Date modified",
            SortKey::Size => "Size",
            SortKey::Type => "Type",
        }
    }
    pub fn from_slug(s: &str) -> Option<SortKey> {
        match s {
            "name" => Some(SortKey::Name),
            "date-modified" => Some(SortKey::DateModified),
            "size" => Some(SortKey::Size),
            "type" => Some(SortKey::Type),
            _ => None,
        }
    }
}

/// Path-bearing errors render bounded (head, true length, tail
/// hash) with credential assignments redacted, in both Debug
/// and Display, even when the variant was forged with a flood.
/// `InvalidPath` payloads built by this module are already the
/// bounded render, never a clone of an unbounded input;
/// `DuplicatePath` payloads are exact because the path was
/// judged valid (at most `MAX_PATH_LEN` bytes) before cloning.
#[derive(Clone, PartialEq, Eq)]
pub enum ExplorerError {
    InvalidPath(String),
    DuplicatePath(String),
    TooManyFolderViews(usize),
    TextTooLong(usize),
}

impl std::fmt::Debug for ExplorerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExplorerError::InvalidPath(p) => f
                .debug_tuple("InvalidPath")
                .field(&bounded_render(p, 128))
                .finish(),
            ExplorerError::DuplicatePath(p) => f
                .debug_tuple("DuplicatePath")
                .field(&bounded_render(p, 128))
                .finish(),
            ExplorerError::TooManyFolderViews(n) => {
                f.debug_tuple("TooManyFolderViews").field(n).finish()
            }
            ExplorerError::TextTooLong(n) => f.debug_tuple("TextTooLong").field(n).finish(),
        }
    }
}

impl std::fmt::Display for ExplorerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExplorerError::InvalidPath(p) => {
                write!(
                    f,
                    "invalid folder path: {:?} (1..={MAX_PATH_LEN} bytes, visible, no control or invisible characters)",
                    bounded_render(p, 128)
                )
            }
            ExplorerError::DuplicatePath(p) => {
                write!(
                    f,
                    "duplicate folder-view path: {:?}",
                    bounded_render(p, 128)
                )
            }
            ExplorerError::TooManyFolderViews(n) => {
                write!(f, "too many folder views: {n} (max {MAX_FOLDER_VIEWS})")
            }
            ExplorerError::TextTooLong(n) => {
                write!(f, "text is {n} bytes (max {MAX_TEXT_BYTES})")
            }
        }
    }
}
impl std::error::Error for ExplorerError {}

fn invalid_path_error(path: &str) -> ExplorerError {
    // Judged and rendered from a bounded prefix; the input is
    // never cloned whole.
    ExplorerError::InvalidPath(bounded_render(path, 128))
}

/// A folder path identity: bounded length judged before any
/// character scan, no control or invisible/default-ignorable
/// material anywhere, and at least one genuinely visible
/// character, so a blank, Braille-blank, filler-only, or
/// combining-only path is refused rather than remembered as a
/// look-alike folder.
fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= MAX_PATH_LEN
        && !path.chars().any(|c| c.is_control() || is_invisible_char(c))
        && has_visible_char(path)
}

/// The Folder Options toggles. Defaults match the classic
/// dialog's safe posture: hidden and protected system files
/// stay hidden, extensions are shown (so a file cannot
/// disguise its type), and search stays out of system files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplorerOptions {
    pub show_hidden_files: bool,
    pub show_file_extensions: bool,
    pub hide_protected_system_files: bool,
    pub single_click_open: bool,
    pub show_nav_pane: bool,
    pub show_preview_pane: bool,
    pub show_details_pane: bool,
    pub launch_folder_windows_separate_process: bool,
    pub restore_previous_folders: bool,
    pub search_include_subfolders: bool,
    pub search_system_files: bool,
    pub recent_files_in_quick_access: bool,
    pub frequent_folders_in_quick_access: bool,
    pub default_open_location: DefaultOpenLocation,
}

impl Default for ExplorerOptions {
    fn default() -> Self {
        ExplorerOptions {
            show_hidden_files: false,
            show_file_extensions: true,
            hide_protected_system_files: true,
            single_click_open: false,
            show_nav_pane: true,
            show_preview_pane: false,
            show_details_pane: false,
            launch_folder_windows_separate_process: false,
            restore_previous_folders: false,
            search_include_subfolders: true,
            search_system_files: false,
            recent_files_in_quick_access: true,
            frequent_folders_in_quick_access: true,
            default_open_location: DefaultOpenLocation::QuickAccess,
        }
    }
}

impl ExplorerOptions {
    /// The classic dialog's "Restore Defaults" for the
    /// option toggles; folder view memory is kept.
    pub fn restore_defaults(&mut self) {
        *self = ExplorerOptions::default();
    }

    /// Protective posture config parsing fails closed to:
    /// hidden/protected/system material stays hidden, extensions
    /// stay shown, no recent/frequent/search exposure, no
    /// restore, single-click off, folder windows isolated, and
    /// Explorer opens to This PC. Stricter than the defaults
    /// where a default is permissive (navigation pane, subfolder
    /// search, Quick Access contents, open location).
    pub fn restrictive() -> Self {
        ExplorerOptions {
            show_hidden_files: false,
            show_file_extensions: true,
            hide_protected_system_files: true,
            single_click_open: false,
            show_nav_pane: false,
            show_preview_pane: false,
            show_details_pane: false,
            launch_folder_windows_separate_process: true,
            restore_previous_folders: false,
            search_include_subfolders: false,
            search_system_files: false,
            recent_files_in_quick_access: false,
            frequent_folders_in_quick_access: false,
            default_open_location: DefaultOpenLocation::ThisPc,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct FolderViewEntry {
    pub path: String,
    pub view_mode: FolderViewMode,
    pub sort_key: SortKey,
    pub ascending: bool,
}

impl std::fmt::Debug for FolderViewEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FolderViewEntry")
            .field("path", &bounded_render(&self.path, 128))
            .field("view_mode", &self.view_mode)
            .field("sort_key", &self.sort_key)
            .field("ascending", &self.ascending)
            .finish()
    }
}

/// Per-folder view memory, oldest entry first. Remembering a
/// folder that is already known updates it and makes it the
/// newest; remembering past the cap evicts the oldest entry,
/// so the memory stays bounded without refusing new folders.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct FolderViewMemory {
    pub entries: Vec<FolderViewEntry>,
}

impl std::fmt::Debug for FolderViewMemory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Forged over-cap lists render a bounded head plus the
        // true length, never the whole flood.
        f.debug_struct("FolderViewMemory")
            .field("entries_len", &self.entries.len())
            .field(
                "entries_head",
                &self.entries.iter().take(8).collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl FolderViewMemory {
    pub fn validate(&self) -> Result<(), ExplorerError> {
        // Entry-count cap judged before any scan or clone: a
        // forged over-cap list is refused by count, not walked.
        if self.entries.len() > MAX_FOLDER_VIEWS {
            return Err(ExplorerError::TooManyFolderViews(self.entries.len()));
        }
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for entry in &self.entries {
            if !valid_path(&entry.path) {
                return Err(invalid_path_error(&entry.path));
            }
            // Duplicate paths are ambiguous: recall serves the
            // first while serialization emits both. The path
            // was judged valid above, so the exact clone is at
            // most MAX_PATH_LEN bytes.
            if !seen.insert(entry.path.as_str()) {
                return Err(ExplorerError::DuplicatePath(entry.path.clone()));
            }
        }
        Ok(())
    }

    pub fn remember(
        &mut self,
        path: &str,
        view_mode: FolderViewMode,
        sort_key: SortKey,
        ascending: bool,
    ) -> Result<(), ExplorerError> {
        if !valid_path(path) {
            return Err(invalid_path_error(path));
        }
        // A forged over-cap list canonicalizes to the newest
        // cap before the retain scan, like ordinary eviction;
        // the scan itself never exceeds the cap.
        if self.entries.len() > MAX_FOLDER_VIEWS {
            let excess = self.entries.len() - MAX_FOLDER_VIEWS;
            self.entries.drain(..excess);
        }
        self.entries.retain(|e| e.path != path);
        while self.entries.len() >= MAX_FOLDER_VIEWS {
            self.entries.remove(0);
        }
        self.entries.push(FolderViewEntry {
            path: path.to_string(),
            view_mode,
            sort_key,
            ascending,
        });
        Ok(())
    }

    pub fn recall(&self, path: &str) -> Option<&FolderViewEntry> {
        // Identity judged before the scan; an invalid or
        // invisible-only path is refused, never matched against
        // a forged entry. The scan is budget-bounded.
        if !valid_path(path) {
            return None;
        }
        self.entries
            .iter()
            .take(MAX_ENTRY_SCAN)
            .find(|e| e.path == path)
    }

    /// Forget one folder's view; `true` if it was remembered.
    pub fn forget(&mut self, path: &str) -> bool {
        if !valid_path(path) {
            return false;
        }
        if self.entries.len() > MAX_FOLDER_VIEWS {
            let excess = self.entries.len() - MAX_FOLDER_VIEWS;
            self.entries.drain(..excess);
        }
        let before = self.entries.len();
        self.entries.retain(|e| e.path != path);
        self.entries.len() != before
    }
}

/// Page preferences rendered as the File Explorer Options
/// rows: the option toggles plus folder view memory.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ExplorerSettings {
    pub options: ExplorerOptions,
    pub folder_views: FolderViewMemory,
}

impl std::fmt::Debug for ExplorerSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExplorerSettings")
            .field("options", &self.options)
            .field("folder_views", &self.folder_views)
            .finish()
    }
}

impl ExplorerSettings {
    pub fn validate(&self) -> Result<(), ExplorerError> {
        self.folder_views.validate()
    }

    /// Bounded by the caps above: the largest valid settings
    /// serialize well under `MAX_TEXT_BYTES`.
    pub fn to_text(&self) -> String {
        let o = &self.options;
        let mut lines = vec![
            format!("explorer.show_hidden_files={}", o.show_hidden_files),
            format!("explorer.show_file_extensions={}", o.show_file_extensions),
            format!(
                "explorer.hide_protected_system_files={}",
                o.hide_protected_system_files
            ),
            format!("explorer.single_click_open={}", o.single_click_open),
            format!("explorer.show_nav_pane={}", o.show_nav_pane),
            format!("explorer.show_preview_pane={}", o.show_preview_pane),
            format!("explorer.show_details_pane={}", o.show_details_pane),
            format!(
                "explorer.launch_folder_windows_separate_process={}",
                o.launch_folder_windows_separate_process
            ),
            format!(
                "explorer.restore_previous_folders={}",
                o.restore_previous_folders
            ),
            format!(
                "explorer.search_include_subfolders={}",
                o.search_include_subfolders
            ),
            format!("explorer.search_system_files={}", o.search_system_files),
            format!(
                "explorer.recent_files_in_quick_access={}",
                o.recent_files_in_quick_access
            ),
            format!(
                "explorer.frequent_folders_in_quick_access={}",
                o.frequent_folders_in_quick_access
            ),
            format!(
                "explorer.default_open_location={}",
                o.default_open_location.slug()
            ),
        ];
        // Canonical export (proof24): valid paths only,
        // first twin wins, capped. The scan of a forged
        // over-cap list is budget-bounded before filtering, so
        // serialization never walks a flood; escaped valid
        // paths cannot inject lines, keys, or separators.
        let mut seen_paths: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for entry in self
            .folder_views
            .entries
            .iter()
            .take(MAX_ENTRY_SCAN)
            .filter(|e| {
                if seen_paths.len() >= MAX_FOLDER_VIEWS
                    || !valid_path(&e.path)
                    || seen_paths.contains(e.path.as_str())
                {
                    return false;
                }
                seen_paths.insert(&e.path);
                true
            })
        {
            lines.push(format!(
                "explorer.folder_view={}:{}:{}:{}",
                esc(&entry.path),
                entry.view_mode.slug(),
                entry.sort_key.slug(),
                entry.ascending
            ));
        }
        lines.join("\n")
    }

    /// Parse the text form. Exact keys with exact values apply
    /// as written. Folded key spellings (case, separators,
    /// invisible/combining material, fullwidth) judge as the
    /// same key but can only restrict, never grant: a variant
    /// forces the restrictive value and locks it against a
    /// later exact line. Wrong-typed exact values fail closed
    /// to the restrictive value and lock it. Duplicate exact
    /// lines resolve most-restrictive in either order; a
    /// permissive value stands only when every occurrence was
    /// an exact permissive line. Folder-view duplicates keep
    /// the first claim, including a malformed or folded first
    /// row, so a later twin cannot surrender-claim the path.
    /// Aggregate line/claim budgets are judged before folding,
    /// scanning, or cloning; exhaustion returns the restrictive
    /// posture with no folder views. `skipped` counts lines not
    /// applied as written.
    pub fn from_text(text: &str) -> Result<(ExplorerSettings, usize), ExplorerError> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(ExplorerError::TextTooLong(text.len()));
        }
        // Line-count budget judged before any per-line work.
        let total_lines = text.lines().count();
        if total_lines > MAX_CONFIG_LINES {
            return Ok((restrictive_settings(), total_lines));
        }
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Scalar {
            ShowHidden,
            ShowExtensions,
            HideProtected,
            SingleClick,
            NavPane,
            PreviewPane,
            DetailsPane,
            SeparateProcess,
            RestoreFolders,
            SearchSubfolders,
            SearchSystem,
            RecentFiles,
            FrequentFolders,
            DefaultLocation,
            FolderView,
        }
        impl Scalar {
            fn exact(self) -> &'static str {
                match self {
                    Scalar::ShowHidden => "explorer.show_hidden_files",
                    Scalar::ShowExtensions => "explorer.show_file_extensions",
                    Scalar::HideProtected => "explorer.hide_protected_system_files",
                    Scalar::SingleClick => "explorer.single_click_open",
                    Scalar::NavPane => "explorer.show_nav_pane",
                    Scalar::PreviewPane => "explorer.show_preview_pane",
                    Scalar::DetailsPane => "explorer.show_details_pane",
                    Scalar::SeparateProcess => "explorer.launch_folder_windows_separate_process",
                    Scalar::RestoreFolders => "explorer.restore_previous_folders",
                    Scalar::SearchSubfolders => "explorer.search_include_subfolders",
                    Scalar::SearchSystem => "explorer.search_system_files",
                    Scalar::RecentFiles => "explorer.recent_files_in_quick_access",
                    Scalar::FrequentFolders => "explorer.frequent_folders_in_quick_access",
                    Scalar::DefaultLocation => "explorer.default_open_location",
                    Scalar::FolderView => "explorer.folder_view",
                }
            }
            fn index(self) -> usize {
                self as usize
            }
        }
        // Canonical folded identity: case, separators,
        // invisible/combining material, and fullwidth spelling
        // judge alike. Key length is judged before folding.
        fn canonical_key(key: &str) -> Option<Scalar> {
            // No raw-length pre-refusal: invisible/separator
            // padding judges like the literal key. The scan is
            // bounded by the line/total budgets the caller
            // judged, and the folded form exits past 48 chars.
            let mut folded = String::new();
            for c in key.chars() {
                let c = match c {
                    '\u{ff01}'..='\u{ff5e}' => char::from_u32(c as u32 - 0xfee0).unwrap_or(c),
                    _ => c,
                };
                if is_invisible_char(c)
                    || is_combining_mark(c)
                    || matches!(c, '.' | '_' | '-' | '/' | ' ' | '\t')
                {
                    continue;
                }
                if !c.is_ascii_alphanumeric() {
                    return None;
                }
                folded.push(c.to_ascii_lowercase());
                if folded.len() > 48 {
                    return None;
                }
            }
            Some(match folded.as_str() {
                "explorershowhiddenfiles" => Scalar::ShowHidden,
                "explorershowfileextensions" => Scalar::ShowExtensions,
                "explorerhideprotectedsystemfiles" => Scalar::HideProtected,
                "explorersingleclickopen" => Scalar::SingleClick,
                "explorershownavpane" => Scalar::NavPane,
                "explorershowpreviewpane" => Scalar::PreviewPane,
                "explorershowdetailspane" => Scalar::DetailsPane,
                "explorerlaunchfolderwindowsseparateprocess" => Scalar::SeparateProcess,
                "explorerrestorepreviousfolders" => Scalar::RestoreFolders,
                "explorersearchincludesubfolders" => Scalar::SearchSubfolders,
                "explorersearchsystemfiles" => Scalar::SearchSystem,
                "explorerrecentfilesinquickaccess" => Scalar::RecentFiles,
                "explorerfrequentfoldersinquickaccess" => Scalar::FrequentFolders,
                "explorerdefaultopenlocation" => Scalar::DefaultLocation,
                "explorerfolderview" => Scalar::FolderView,
                _ => return None,
            })
        }
        fn set_scalar(o: &mut ExplorerOptions, scalar: Scalar, restrictive: bool) {
            // Restrictive/permissive pair per field; see
            // ExplorerOptions::restrictive for the posture.
            match scalar {
                Scalar::ShowHidden => o.show_hidden_files = !restrictive,
                Scalar::ShowExtensions => o.show_file_extensions = restrictive,
                Scalar::HideProtected => o.hide_protected_system_files = restrictive,
                Scalar::SingleClick => o.single_click_open = !restrictive,
                Scalar::NavPane => o.show_nav_pane = !restrictive,
                Scalar::PreviewPane => o.show_preview_pane = !restrictive,
                Scalar::DetailsPane => o.show_details_pane = !restrictive,
                Scalar::SeparateProcess => o.launch_folder_windows_separate_process = restrictive,
                Scalar::RestoreFolders => o.restore_previous_folders = !restrictive,
                Scalar::SearchSubfolders => o.search_include_subfolders = !restrictive,
                Scalar::SearchSystem => o.search_system_files = !restrictive,
                Scalar::RecentFiles => o.recent_files_in_quick_access = !restrictive,
                Scalar::FrequentFolders => o.frequent_folders_in_quick_access = !restrictive,
                Scalar::DefaultLocation => {
                    o.default_open_location = if restrictive {
                        DefaultOpenLocation::ThisPc
                    } else {
                        DefaultOpenLocation::QuickAccess
                    }
                }
                Scalar::FolderView => {}
            }
        }
        // Whether an exact parsed value is the restrictive one.
        fn bool_is_restrictive(scalar: Scalar, value: bool) -> bool {
            match scalar {
                Scalar::ShowExtensions | Scalar::HideProtected | Scalar::SeparateProcess => value,
                _ => !value,
            }
        }
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum ScalarState {
            Unseen,
            Permissive,
            LockedRestrictive,
        }
        let mut settings = ExplorerSettings::default();
        let mut skipped = 0usize;
        let mut states = [ScalarState::Unseen; 15];
        // Claimed folder-view paths, tracked across the whole
        // parse so eviction past the cap cannot resurrect a
        // duplicate. Aggregate claim count/bytes are budgeted;
        // exhaustion fails closed below.
        let mut claimed: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut claimed_bytes = 0usize;
        for (idx, raw_line) in text.lines().enumerate() {
            // Per-line length judged before trimming, splitting,
            // folding, or cloning. An over-long line naming a
            // known scalar (judged from a bounded key prefix)
            // still locks that scalar restrictive.
            if raw_line.len() > MAX_CONFIG_LINE_BYTES {
                skipped += 1;
                // Key judged from the part before the first `=`;
                // a key flood past the scan budget fails closed
                // whole rather than shielding a variant key.
                let Some(eq) = raw_line.find('=') else {
                    continue;
                };
                let raw_key = &raw_line[..eq];
                if raw_key.len() > 8192 {
                    return Ok((restrictive_settings(), skipped - 1 + (total_lines - idx)));
                }
                if let Some(scalar) = canonical_key(raw_key.trim()) {
                    if scalar == Scalar::FolderView {
                        // Malformed long row still claims its
                        // path when the segment is bounded, so a
                        // later valid twin cannot surrender it.
                        let value = &raw_line[eq + 1..];
                        let segment_end = value
                            .char_indices()
                            .take_while(|(pos, _)| *pos <= 3 * MAX_PATH_LEN)
                            .find(|(_, c)| *c == ':')
                            .map(|(pos, _)| pos);
                        if let Some(segment_end) = segment_end {
                            if let Some(path) = unesc_bounded(&value[..segment_end]) {
                                if claimed.len() < MAX_CLAIMED_FOLDER_VIEWS
                                    && claimed_bytes.saturating_add(path.len())
                                        <= MAX_CLAIMED_FOLDER_BYTES
                                    && claimed.insert(path.clone())
                                {
                                    claimed_bytes += path.len();
                                }
                            }
                        }
                    } else {
                        states[scalar.index()] = ScalarState::LockedRestrictive;
                        set_scalar(&mut settings.options, scalar, true);
                    }
                }
                continue;
            }
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((raw_key, value)) = line.split_once('=') else {
                skipped += 1;
                continue;
            };
            let Some(scalar) = canonical_key(raw_key) else {
                skipped += 1;
                continue;
            };
            if scalar == Scalar::FolderView {
                // Path segment judged by length before any
                // unescape or clone: an escaped valid path is
                // at most 3 * MAX_PATH_LEN bytes, and a decoded
                // path over the cap can never be claimed by a
                // valid twin, so oversized rows need no claim.
                let raw_path = value.split(':').next().unwrap_or("");
                if raw_path.len() > 3 * MAX_PATH_LEN {
                    skipped += 1;
                    continue;
                }
                let Some(path) = unesc_bounded(raw_path) else {
                    skipped += 1;
                    continue;
                };
                if claimed.len() >= MAX_CLAIMED_FOLDER_VIEWS
                    || claimed_bytes.saturating_add(path.len()) > MAX_CLAIMED_FOLDER_BYTES
                {
                    // Aggregate claim budget exhausted: fail
                    // closed to the restrictive posture, with
                    // this and every remaining line skipped.
                    return Ok((restrictive_settings(), skipped + (total_lines - idx)));
                }
                if !claimed.insert(path.clone()) {
                    skipped += 1;
                    continue;
                }
                claimed_bytes += path.len();
                if raw_key != scalar.exact() {
                    // Folded spelling claims the path but can
                    // never grant the entry.
                    skipped += 1;
                    continue;
                }
                let mut parts = value.split(':');
                let _ = parts.next();
                let (Some(view), Some(sort), Some(ascending), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    skipped += 1;
                    continue;
                };
                let parsed = FolderViewMode::from_slug(view)
                    .zip(SortKey::from_slug(sort))
                    .zip(parse_bool(ascending));
                let Some(((view_mode, sort_key), ascending)) = parsed else {
                    skipped += 1;
                    continue;
                };
                if settings
                    .folder_views
                    .remember(&path, view_mode, sort_key, ascending)
                    .is_err()
                {
                    skipped += 1;
                }
                continue;
            }
            if raw_key != scalar.exact() {
                // Folded spelling: restrict, never grant, and
                // lock against a later exact permissive line.
                states[scalar.index()] = ScalarState::LockedRestrictive;
                set_scalar(&mut settings.options, scalar, true);
                skipped += 1;
                continue;
            }
            // Exact key: only an exact value spelling grants.
            let restrictive_value = if scalar == Scalar::DefaultLocation {
                match value {
                    "this-pc" => Some(true),
                    "quick-access" => Some(false),
                    _ => None,
                }
            } else {
                parse_bool(value).map(|v| bool_is_restrictive(scalar, v))
            };
            match restrictive_value {
                // Wrong-typed: fail closed and lock.
                None => {
                    states[scalar.index()] = ScalarState::LockedRestrictive;
                    set_scalar(&mut settings.options, scalar, true);
                    skipped += 1;
                }
                Some(true) => {
                    // Most-restrictive duplicate resolution: a
                    // restrictive occurrence locks the field.
                    if states[scalar.index()] != ScalarState::Unseen {
                        skipped += 1;
                    }
                    states[scalar.index()] = ScalarState::LockedRestrictive;
                    set_scalar(&mut settings.options, scalar, true);
                }
                Some(false) => match states[scalar.index()] {
                    ScalarState::Unseen => {
                        states[scalar.index()] = ScalarState::Permissive;
                        set_scalar(&mut settings.options, scalar, false);
                    }
                    ScalarState::Permissive => {
                        // Benign exact duplicate of the standing
                        // permissive value; counted, not reapplied.
                        skipped += 1;
                    }
                    ScalarState::LockedRestrictive => {
                        skipped += 1;
                    }
                },
            }
        }
        Ok((settings, skipped))
    }
}

fn restrictive_settings() -> ExplorerSettings {
    ExplorerSettings {
        options: ExplorerOptions::restrictive(),
        folder_views: FolderViewMemory::default(),
    }
}

fn parse_bool(s: &str) -> Option<bool> {
    foundation::text::parse_bool(s)
}

fn esc(s: &str) -> String {
    foundation::text::escape_colon_equals_field(s)
}

/// Bounded single-pass unescape of a folder-view path segment.
/// Output is capped at `MAX_PATH_LEN` before allocating past
/// it; an over-cap decode is refused (`None`) rather than
/// cloned. Only the serializer's escapes decode; any other
/// `%` spelling stays literal, so a stored `%3A` folder name
/// round-trips through its `%253A` escaped form exactly.
fn unesc_bounded(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len().min(MAX_PATH_LEN));
    let mut rest = s;
    while let Some(pos) = rest.find('%') {
        let (head, tail) = rest.split_at(pos);
        if out.len() + head.len() > MAX_PATH_LEN {
            return None;
        }
        out.push_str(head);
        let decoded = match tail.get(..3) {
            Some("%0A") => Some('\n'),
            Some("%3D") => Some('='),
            Some("%3A") => Some(':'),
            Some("%25") => Some('%'),
            _ => None,
        };
        match decoded {
            Some(c) => {
                if out.len() + c.len_utf8() > MAX_PATH_LEN {
                    return None;
                }
                out.push(c);
                rest = &tail[3..];
            }
            None => {
                if out.len() + 1 > MAX_PATH_LEN {
                    return None;
                }
                out.push('%');
                rest = &tail[1..];
            }
        }
    }
    if out.len() + rest.len() > MAX_PATH_LEN {
        return None;
    }
    out.push_str(rest);
    Some(out)
}

// ---------------------------------------------------------------------
// Host executor round 2: Explorer Options -> host
// ---------------------------------------------------------------------
// The model was pure; this applies it to the host file manager.
// Windows: HKCU Explorer Advanced values Explorer reads. Linux:
// GNOME Nautilus + GTK file-chooser preferences (read back).
// macOS: Finder defaults. Panes, Quick Access contents, search
// scope and per-folder view memory are CrabbyFiles behaviour with
// no host equivalent and are refused by name.

use crate::settings_backends::{CommandRunner, HostApply, HostOutcome};
use crate::settings_personalization::OsKind;

// Executor argv is judged by construction: every argument is a
// fixed literal or derived from a bool/enum toggle. No path,
// identity, or other user text reaches argv, so there is no
// injection or credential surface in this leg; the tests pin
// the argv shape for every OS.

pub fn apply_explorer_options_host_with(
    runner: &dyn CommandRunner,
    os: OsKind,
    o: &ExplorerOptions,
) -> HostOutcome {
    let mut a = HostApply::new();
    match os {
        OsKind::Linux => {
            a.gsettings_bool(
                runner,
                "show hidden files (Nautilus)",
                "org.gnome.nautilus.preferences",
                "show-hidden-files",
                o.show_hidden_files,
            );
            a.gsettings_bool(
                runner,
                "show hidden files (file chooser)",
                "org.gtk.Settings.FileChooser",
                "show-hidden",
                o.show_hidden_files,
            );
            a.gsettings(
                runner,
                "click policy",
                "org.gnome.nautilus.preferences",
                "click-policy",
                if o.single_click_open {
                    "single"
                } else {
                    "double"
                },
            );
            a.gsettings_bool(
                runner,
                "restore previous folders",
                "org.gnome.nautilus.preferences",
                "restore-session",
                o.restore_previous_folders,
            );
            a.leg_refused(
                "show file extensions",
                "Nautilus/GTK always show extensions; no host toggle exists",
            );
            a.leg_refused("protected system files",
                "Linux has no protected-system-file visibility class; hidden-file policy above is the equivalent");
        }
        OsKind::Windows => {
            let advanced = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
            a.reg_dword(
                runner,
                "show hidden files",
                advanced,
                "Hidden",
                if o.show_hidden_files { 1 } else { 2 },
            );
            a.reg_dword(
                runner,
                "hide file extensions",
                advanced,
                "HideFileExt",
                u32::from(!o.show_file_extensions),
            );
            a.reg_dword(
                runner,
                "show protected system files",
                advanced,
                "ShowSuperHidden",
                u32::from(!o.hide_protected_system_files),
            );
            a.reg_dword(
                runner,
                "launch folder windows in separate process",
                advanced,
                "SeparateProcess",
                u32::from(o.launch_folder_windows_separate_process),
            );
            a.reg_dword(
                runner,
                "restore previous folders",
                advanced,
                "PersistBrowsers",
                u32::from(o.restore_previous_folders),
            );
            a.reg_dword(
                runner,
                "recent files in Quick Access",
                advanced,
                "Start_TrackDocs",
                u32::from(o.recent_files_in_quick_access),
            );
            a.reg_dword(
                runner,
                "frequent folders in Quick Access",
                advanced,
                "Start_TrackProgs",
                u32::from(o.frequent_folders_in_quick_access),
            );
            a.reg_dword(
                runner,
                "default open location",
                advanced,
                "LaunchTo",
                match o.default_open_location {
                    DefaultOpenLocation::QuickAccess => 2,
                    DefaultOpenLocation::ThisPc => 1,
                },
            );
            a.leg_refused(
                "single-click open",
                "stored in the binary ShellState value; not rewriting an undocumented binary blob",
            );
        }
        OsKind::MacOs => {
            a.defaults_bool(
                runner,
                "show hidden files",
                "com.apple.finder",
                "AppleShowAllFiles",
                o.show_hidden_files,
            );
            a.defaults_bool(
                runner,
                "show all file extensions",
                "NSGlobalDomain",
                "AppleShowAllExtensions",
                o.show_file_extensions,
            );
            a.defaults_bool(
                runner,
                "recent files in Finder sidebar",
                "com.apple.finder",
                "ShowRecentTags",
                o.recent_files_in_quick_access,
            );
            a.leg_refused(
                "single-click open and protected system files",
                "Finder has no single-click-open or protected-file visibility setting",
            );
            a.leg_refused(
                "default open location",
                "Finder new-window target is a path value this layer does not guess",
            );
        }
        OsKind::Other => {
            a.leg_refused(
                "explorer options",
                "no host file-manager backend known for this OS",
            );
        }
    }
    if os != OsKind::Other {
        a.leg_refused(
            "navigation/preview/details panes",
            "CrabbyFiles pane layout with no host equivalent",
        );
        a.leg_refused(
            "search scope (subfolders/system files)",
            "CrabbyFiles search policy; host search indexing is a Search-settings leg",
        );
        a.leg_refused(
            "per-folder view memory",
            "CrabbyFiles-owned state; host folder-view stores are binary/proprietary",
        );
    }
    a.finish("Explorer Options")
}

#[cfg(test)]
mod host_round2_tests {
    use super::*;
    use crate::settings_backends::{CommandOutput, HostStatus, MockRunner};

    #[test]
    fn explorer_options_all_oses() {
        let o = ExplorerOptions::default();
        let probe = apply_explorer_options_host_with(&MockRunner::new(), OsKind::Linux, &o);
        let mut mock = MockRunner::new();
        for argv in &probe.attempted {
            if argv.len() == 5 && argv[1] == "set" {
                mock = mock
                    .on(
                        &[&argv[0], &argv[1], &argv[2], &argv[3], &argv[4]],
                        CommandOutput::ok(""),
                    )
                    .on(
                        &["gsettings", "get", &argv[2], &argv[3]],
                        CommandOutput::ok(format!("{}\n", argv[4])),
                    );
            }
        }
        let out = apply_explorer_options_host_with(&mock, OsKind::Linux, &o);
        assert_eq!(out.applied_legs, 4, "{}", out.message);
        let out = apply_explorer_options_host_with(&MockRunner::new(), OsKind::Windows, &o);
        assert!(out.attempted.iter().all(|a| a[0] == "reg"));
        assert!(out
            .attempted
            .iter()
            .any(|a| a.contains(&"HideFileExt".to_string())));
        let out = apply_explorer_options_host_with(&MockRunner::new(), OsKind::MacOs, &o);
        assert!(out.attempted.iter().all(|a| a[0] == "defaults"));
        let out = apply_explorer_options_host_with(&MockRunner::new(), OsKind::Other, &o);
        assert_eq!(out.status, HostStatus::Refused);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_classic_safe_posture() {
        let o = ExplorerOptions::default();
        assert!(!o.show_hidden_files);
        assert!(o.show_file_extensions);
        assert!(o.hide_protected_system_files);
        assert!(!o.single_click_open);
        assert!(o.show_nav_pane);
        assert!(!o.show_preview_pane);
        assert!(!o.show_details_pane);
        assert!(!o.launch_folder_windows_separate_process);
        assert!(!o.restore_previous_folders);
        assert!(o.search_include_subfolders);
        assert!(!o.search_system_files);
        assert!(o.recent_files_in_quick_access);
        assert!(o.frequent_folders_in_quick_access);
        assert_eq!(o.default_open_location, DefaultOpenLocation::QuickAccess);
        assert_eq!(
            DefaultOpenLocation::from_slug("this-pc"),
            Some(DefaultOpenLocation::ThisPc)
        );
        assert_eq!(
            FolderViewMode::from_slug("details"),
            Some(FolderViewMode::Details)
        );
        assert_eq!(SortKey::from_slug("bogus"), None);
        let mut changed = o.clone();
        changed.show_hidden_files = true;
        changed.restore_defaults();
        assert_eq!(changed, o);
    }

    #[test]
    fn path_validation_refusals() {
        let mut memory = FolderViewMemory::default();
        assert!(matches!(
            memory.remember("", FolderViewMode::Icons, SortKey::Name, true),
            Err(ExplorerError::InvalidPath(_))
        ));
        assert!(matches!(
            memory.remember(
                &"x".repeat(MAX_PATH_LEN + 1),
                FolderViewMode::Icons,
                SortKey::Name,
                true
            ),
            Err(ExplorerError::InvalidPath(_))
        ));
        assert!(matches!(
            memory.remember("/tmp/a\nb", FolderViewMode::Icons, SortKey::Name, true),
            Err(ExplorerError::InvalidPath(_))
        ));
        assert!(memory.entries.is_empty());
        assert_eq!(memory.recall("/nowhere"), None);
        assert!(!memory.forget("/nowhere"));
    }

    #[test]
    fn remember_recall_updates_and_evicts_oldest() {
        let mut memory = FolderViewMemory::default();
        for i in 0..MAX_FOLDER_VIEWS {
            memory
                .remember(
                    &format!("/folder{i}"),
                    FolderViewMode::Icons,
                    SortKey::Name,
                    true,
                )
                .unwrap();
        }
        // Re-remembering the oldest folder updates it and
        // makes it newest, so the next eviction takes the
        // folder after it.
        memory
            .remember("/folder0", FolderViewMode::Details, SortKey::Size, false)
            .unwrap();
        assert_eq!(memory.entries.len(), MAX_FOLDER_VIEWS);
        let recalled = memory.recall("/folder0").unwrap();
        assert_eq!(recalled.view_mode, FolderViewMode::Details);
        assert_eq!(recalled.sort_key, SortKey::Size);
        assert!(!recalled.ascending);
        memory
            .remember("/new", FolderViewMode::Tiles, SortKey::Type, true)
            .unwrap();
        assert_eq!(memory.entries.len(), MAX_FOLDER_VIEWS);
        assert!(memory.recall("/folder0").is_some());
        assert!(memory.recall("/folder1").is_none());
        assert!(memory.recall("/new").is_some());
        assert!(memory.forget("/new"));
        assert!(memory.recall("/new").is_none());
    }

    #[test]
    fn text_round_trip_and_bounds() {
        let mut settings = ExplorerSettings::default();
        settings.options.show_hidden_files = true;
        settings.options.default_open_location = DefaultOpenLocation::ThisPc;
        settings
            .folder_views
            .remember(
                "C:\\Users\\sam\\a=b",
                FolderViewMode::List,
                SortKey::DateModified,
                false,
            )
            .unwrap();
        let (parsed, skipped) = ExplorerSettings::from_text(&settings.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(parsed, settings);
        let (parsed, skipped) = ExplorerSettings::from_text(
            "explorer.show_hidden_files=true\nexplorer.bogus=true\ngarbage",
        )
        .unwrap();
        assert!(parsed.options.show_hidden_files);
        assert_eq!(skipped, 2);
        assert!(ExplorerSettings::from_text(&"x".repeat(MAX_TEXT_BYTES + 1)).is_err());
    }
}

// ------------------------------------------------------------ native rows

impl ExplorerSettings {
    /// Native Settings rows. Scalar ids match the serialized
    /// text keys so stored overrides keep applying.
    pub fn rows(&self) -> Vec<crate::settings::Row> {
        use crate::settings::{row_choice, row_info, row_toggle};
        let o = &self.options;
        vec![
            row_toggle(
                "explorer.show_hidden_files",
                "Show hidden files",
                "Show files and folders marked hidden; stored preference",
                o.show_hidden_files,
            ),
            row_toggle(
                "explorer.show_file_extensions",
                "Show file extensions",
                "Always show extensions for known file types; stored preference",
                o.show_file_extensions,
            ),
            row_toggle(
                "explorer.hide_protected_system_files",
                "Hide protected system files",
                "Keep protected operating-system files hidden (recommended)",
                o.hide_protected_system_files,
            ),
            row_toggle(
                "explorer.single_click_open",
                "Single-click to open",
                "Open items with a single click instead of double; stored preference",
                o.single_click_open,
            ),
            row_toggle(
                "explorer.show_nav_pane",
                "Navigation pane",
                "Show the folder tree pane; stored preference",
                o.show_nav_pane,
            ),
            row_toggle(
                "explorer.show_preview_pane",
                "Preview pane",
                "Show a preview of the selected file; stored preference",
                o.show_preview_pane,
            ),
            row_toggle(
                "explorer.show_details_pane",
                "Details pane",
                "Show file details beside the list; stored preference",
                o.show_details_pane,
            ),
            row_toggle(
                "explorer.launch_folder_windows_separate_process",
                "Separate process per folder window",
                "Isolate folder windows so one crash cannot take the others; stored preference",
                o.launch_folder_windows_separate_process,
            ),
            row_toggle(
                "explorer.restore_previous_folders",
                "Restore previous folders",
                "Reopen folders that were open at sign-out; stored preference",
                o.restore_previous_folders,
            ),
            row_toggle(
                "explorer.recent_files_in_quick_access",
                "Recent files in Quick Access",
                "Show recently used files in Quick Access; stored preference",
                o.recent_files_in_quick_access,
            ),
            row_toggle(
                "explorer.frequent_folders_in_quick_access",
                "Frequent folders in Quick Access",
                "Show frequently used folders in Quick Access; stored preference",
                o.frequent_folders_in_quick_access,
            ),
            row_toggle(
                "explorer.search_include_subfolders",
                "Search subfolders",
                "Include subfolders when searching from a folder; stored preference",
                o.search_include_subfolders,
            ),
            row_toggle(
                "explorer.search_system_files",
                "Search system files",
                "Include system files and folders in search; stored preference",
                o.search_system_files,
            ),
            row_choice(
                "explorer.default_open_location",
                "File Explorer opens to",
                "Start page for new Explorer windows; stored preference",
                &[("quick-access", "Quick Access"), ("this-pc", "This PC")],
                o.default_open_location.slug(),
            ),
            row_info(
                "explorer.folder_view_count",
                "Remembered folder views",
                "Per-folder view settings kept within a bounded memory",
                format!("{} folders", self.folder_views.entries.len()),
            ),
        ]
    }
}

#[cfg(test)]
mod rows_tests {
    use super::*;

    #[test]
    fn rows_keep_text_keys() {
        let rows = ExplorerSettings::default().rows();
        for id in [
            "explorer.show_hidden_files",
            "explorer.show_file_extensions",
            "explorer.default_open_location",
        ] {
            assert!(rows.iter().any(|r| r.id == id), "missing {id}");
        }
    }
}

#[cfg(test)]
mod proof14_tests {
    use super::*;
    #[test]
    fn proof14_duplicate_scalars_cannot_expose_protected_files() {
        let (s, skipped) = ExplorerSettings::from_text("explorer.show_hidden_files=false\nexplorer.hide_protected_system_files=true\nexplorer.search_system_files=false\nexplorer.show_hidden_files=true\nexplorer.hide_protected_system_files=false\nexplorer.search_system_files=true\n").unwrap();
        let o = &s.options;
        assert!(
            !o.show_hidden_files && o.hide_protected_system_files && !o.search_system_files,
            "{o:?}"
        );
        assert!(skipped >= 3, "duplicates not counted: {skipped}");
    }

    #[test]
    fn proof15_invalid_first_scalar_still_claims_key() {
        // Fail-safe pin: a malformed first value claims the
        // key, so the later well-formed duplicate that would
        // expose protected files is still refused and the
        // protective default stands.
        let (s, skipped) = ExplorerSettings::from_text(
            "explorer.hide_protected_system_files=junk\nexplorer.hide_protected_system_files=false\n",
        )
        .unwrap();
        assert!(s.options.hide_protected_system_files, "{:?}", s.options);
        assert!(skipped >= 2, "both lines not counted: {skipped}");
    }
}

#[cfg(test)]
mod proof17_tests {
    use super::*;

    #[test]
    fn proof17_duplicate_folder_view_first_wins_and_validate_refuses_dupes() {
        // Duplicate persisted folder_view lines for one path:
        // first wins and the later copy is counted, instead of
        // remember() silently overwriting the earlier view.
        let (s, skipped) = ExplorerSettings::from_text(
            "explorer.folder_view=/docs:details:name:true\n\
             explorer.folder_view=/docs:icons:size:false\n",
        )
        .unwrap();
        let entry = s.folder_views.recall("/docs").expect("folder view kept");
        assert_eq!(
            entry.view_mode,
            FolderViewMode::Details,
            "duplicate last-won"
        );
        assert!(entry.ascending, "duplicate last-won");
        assert!(skipped >= 1, "duplicate folder_view not counted: {skipped}");
        // Forged pub-field memory with duplicate paths is not
        // a valid memory (recall would serve the first while
        // serialization emits both).
        let forged = FolderViewMemory {
            entries: vec![
                FolderViewEntry {
                    path: "/docs".into(),
                    view_mode: FolderViewMode::Details,
                    sort_key: SortKey::Name,
                    ascending: true,
                },
                FolderViewEntry {
                    path: "/docs".into(),
                    view_mode: FolderViewMode::Icons,
                    sort_key: SortKey::Size,
                    ascending: false,
                },
            ],
        };
        assert!(forged.validate().is_err(), "duplicate entries validated");
    }
}

#[cfg(test)]
mod proof24_tests {
    use super::*;
    #[test]
    fn proof24_malformed_folder_view_claims_path_and_to_text_canonical() {
        let text = "explorer.folder_view=/home/u:garbage:name:true\n\
                    explorer.folder_view=/home/u:icons:name:true\n";
        let (s, skipped) = ExplorerSettings::from_text(text).unwrap();
        assert!(
            s.folder_views.recall("/home/u").is_none(),
            "malformed twin surrendered path"
        );
        assert_eq!(skipped, 2);
        let mut s = ExplorerSettings::default();
        for _ in 0..2 {
            s.folder_views.entries.push(FolderViewEntry {
                path: "/docs".into(),
                view_mode: FolderViewMode::Icons,
                sort_key: SortKey::Name,
                ascending: true,
            });
        }
        s.folder_views.entries.push(FolderViewEntry {
            path: "/bad\u{7}path".into(),
            view_mode: FolderViewMode::Icons,
            sort_key: SortKey::Name,
            ascending: true,
        });
        let (back, skipped) = ExplorerSettings::from_text(&s.to_text()).unwrap();
        assert_eq!(back.folder_views.entries.len(), 1);
        assert_eq!(skipped, 0, "to_text emitted duplicate/control folder views");
    }
}

#[cfg(test)]
mod chief0311_tests {
    use super::*;

    #[test]
    fn chief0311_folder_view_dedup_first_wins() {
        let mut s = ExplorerSettings::default();
        for _ in 0..50 {
            s.folder_views.entries.push(FolderViewEntry {
                path: "/home/u/docs".into(),
                view_mode: FolderViewMode::Details,
                sort_key: SortKey::Name,
                ascending: true,
            });
        }
        let text = s.to_text();
        assert_eq!(text.matches("explorer.folder_view=").count(), 1, "{text}");
        // Parse: first row wins, repeats counted skipped; a
        // malformed first row still claims its path.
        let mut input = String::from(
            "explorer.folder_view=/a:details:name:true\nexplorer.folder_view=/a:icons:size:false\n",
        );
        for _ in 0..200 {
            input.push_str("explorer.folder_view=/a:icons:size:false\n");
        }
        input
            .push_str("explorer.folder_view=/b:bogus\nexplorer.folder_view=/b:details:name:true\n");
        let (back, skipped) = ExplorerSettings::from_text(&input).unwrap();
        assert_eq!(back.folder_views.entries.len(), 1);
        assert_eq!(
            back.folder_views.entries[0].view_mode,
            FolderViewMode::Details
        );
        assert_eq!(skipped, 203);
    }
}

#[cfg(test)]
mod chief1111_tests {
    use super::*;

    #[test]
    fn chief1111_validate_cap_before_scan_and_first_error_order() {
        let entry = |path: &str| FolderViewEntry {
            path: path.into(),
            view_mode: FolderViewMode::Details,
            sort_key: SortKey::Name,
            ascending: true,
        };
        // Over-cap forged list: refused by count before any
        // scan or clone, however valid its entries are.
        let forged = FolderViewMemory {
            entries: (0..5000).map(|i| entry(&format!("/tmp/f{i}"))).collect(),
        };
        assert!(matches!(
            forged.validate(),
            Err(ExplorerError::TooManyFolderViews(5000))
        ));
        // Within the cap, first error in list order stands:
        // duplicate after valid entries, invalid before it.
        let mut memory = FolderViewMemory {
            entries: (0..MAX_FOLDER_VIEWS)
                .map(|i| entry(&format!("/tmp/f{i}")))
                .collect(),
        };
        memory.entries[MAX_FOLDER_VIEWS - 1] = entry("/tmp/f0");
        assert!(matches!(
            memory.validate(),
            Err(ExplorerError::DuplicatePath(p)) if p == "/tmp/f0"
        ));
        memory.entries[0] = entry("bad\u{1}path");
        assert!(matches!(
            memory.validate(),
            Err(ExplorerError::InvalidPath(_))
        ));
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn invisible_class_and_visible_path_refusal() {
        // Complete Cf/default-ignorable class samples,
        // including the named fillers, Braille blank, and Tags.
        for bad in [
            '\u{00ad}',
            '\u{0600}',
            '\u{061c}',
            '\u{06dd}',
            '\u{070f}',
            '\u{0890}',
            '\u{08e2}',
            '\u{180e}',
            '\u{200b}',
            '\u{200e}',
            '\u{202a}',
            '\u{202e}',
            '\u{2060}',
            '\u{2066}',
            '\u{feff}',
            '\u{fff9}',
            '\u{110bd}',
            '\u{13430}',
            '\u{1bca0}',
            '\u{1d173}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{17b4}',
            '\u{180b}',
            '\u{180f}',
            '\u{2028}',
            '\u{2029}',
            '\u{2065}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{fff0}',
            '\u{e0001}',
            '\u{e0020}',
            '\u{e007f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            assert!(is_invisible_char(bad), "{bad:?} not invisible");
            let mut memory = FolderViewMemory::default();
            assert!(
                memory
                    .remember(
                        &format!("/docs{bad}evil"),
                        FolderViewMode::Icons,
                        SortKey::Name,
                        true
                    )
                    .is_err(),
                "path with {bad:?} remembered"
            );
            assert!(memory.entries.is_empty());
        }
        // Visible refusal: blank, whitespace-only, filler-only,
        // Braille-only, and combining-only paths are not
        // identities.
        for blank in [
            "",
            "   ",
            "\u{2800}",
            "\u{3164}\u{ffa0}",
            "\u{0301}",
            "\u{200b}",
        ] {
            let mut memory = FolderViewMemory::default();
            assert!(
                memory
                    .remember(blank, FolderViewMode::Icons, SortKey::Name, true)
                    .is_err(),
                "blank path {blank:?} remembered"
            );
            assert_eq!(memory.recall(blank), None);
            assert!(!memory.forget(blank));
        }
        // Benign twins stay exact, including decomposed accents,
        // symbols, spaces inside, and a bare root.
        for good in [
            "/home/sam/my docs",
            "C:\\Users\\sam",
            "/",
            "/cafe\u{301}",
            "/\u{2605}",
        ] {
            let mut memory = FolderViewMemory::default();
            memory
                .remember(good, FolderViewMode::Details, SortKey::Name, true)
                .unwrap();
            assert_eq!(memory.recall(good).unwrap().path, good);
        }
    }

    #[test]
    fn bounded_debug_display_and_credential_redaction() {
        // Floods render head + true length + tail hash, bounded,
        // and distinct tails stay distinct.
        let flood_a = format!("/{}aaaa", "x".repeat(100_000));
        let flood_b = format!("/{}bbbb", "x".repeat(100_000));
        let entry = |path: String| FolderViewEntry {
            path,
            view_mode: FolderViewMode::Icons,
            sort_key: SortKey::Name,
            ascending: true,
        };
        let debug_a = format!("{:?}", entry(flood_a.clone()));
        let debug_b = format!("{:?}", entry(flood_b));
        assert!(debug_a.len() < 512, "{}", debug_a.len());
        assert!(debug_a.contains("100005 bytes"), "{debug_a}");
        assert_ne!(debug_a, debug_b);
        let memory = FolderViewMemory {
            entries: (0..50_000).map(|i| entry(format!("/f{i}"))).collect(),
        };
        let debug = format!("{memory:?}");
        assert!(debug.len() < 2048, "{}", debug.len());
        assert!(debug.contains("entries_len: 50000"), "{debug}");
        let settings = ExplorerSettings {
            options: ExplorerOptions::default(),
            folder_views: memory,
        };
        assert!(format!("{settings:?}").len() < 4096);
        // Error payloads are bounded renders, never flood clones.
        let mut memory = FolderViewMemory::default();
        let err = memory
            .remember(&flood_a, FolderViewMode::Icons, SortKey::Name, true)
            .unwrap_err();
        match &err {
            ExplorerError::InvalidPath(p) => assert!(p.len() < 256, "{}", p.len()),
            other => panic!("{other:?}"),
        }
        assert!(format!("{err}").len() < 512);
        assert!(format!("{err:?}").len() < 512);
        // Credential assignments redact in rendered text;
        // benign look-alikes stay exact.
        for (raw, secret) in [
            ("/docs/token=hunter2", "hunter2"),
            ("/docs/PASSWORD: hunter2", "hunter2"),
            ("/docs/api-key=hunter2", "hunter2"),
            ("/docs/access_token=hunter2", "hunter2"),
            ("/docs/mytoken=hunter2", "hunter2"),
            ("/docs/passwords=hunter2", "hunter2"),
            ("/docs/token%3Dhunter2", "hunter2"),
            ("Bearer hunter2", "hunter2"),
            ("https://sam:hunter2@example.invalid/x", "hunter2"),
            ("/docs/pass-word=hunter2", "hunter2"),
            ("/docs/pass word=hunter2", "hunter2"),
            ("/docs/api key=hunter2", "hunter2"),
            ("/docs/seed-phrase=hunter2", "hunter2"),
            ("/docs/keystore=hunter2", "hunter2"),
            ("/docs/%74oken=hunter2", "hunter2"),
            ("/docs/token\u{200b}=hunter2", "hunter2"),
            ("/docs/password hunter2", "hunter2"),
            ("Bearer hunter2.more", "hunter2.more"),
            ("https://sam%3Ahunter2@example.invalid/x", "hunter2"),
        ] {
            let rendered = bounded_render(raw, 128);
            assert!(!rendered.contains(secret), "{raw} -> {rendered}");
            assert!(rendered.contains("[redacted]"), "{raw} -> {rendered}");
        }
        for benign in [
            "/docs/tokenizer=notes",
            "/docs/secretary=notes",
            "/docs/pinpoint=notes",
            "/docs/author=notes",
            "/docs/passage=notes",
            "/docs/monkey=notes",
            "/docs/barcode=notes",
            "/docs/password-policy=required",
            "/docs/cookie-recipe=notes",
            "/docs/session-count=3",
            "/docs/password policy",
            "/docs/token count",
            "/home/sam/docs",
        ] {
            assert_eq!(bounded_render(benign, 128), benign);
        }
    }

    #[test]
    fn folded_wrong_typed_and_duplicate_scalars_most_restrictive() {
        // Folded spellings restrict, never grant, and lock
        // against a later exact permissive line.
        for variant in [
            "EXPLORER.SHOW_HIDDEN_FILES=true",
            "explorer/show-hidden-files=true",
            "explorer . show_hidden_files=true",
            "explorer.show_hidden_files =true",
            "explorer.show\u{200b}_hidden_files=true",
            "\u{ff45}xplorer.show_hidden_files=true",
        ] {
            let text = format!("{variant}\nexplorer.show_hidden_files=true\n");
            let (s, skipped) = ExplorerSettings::from_text(&text).unwrap();
            assert!(!s.options.show_hidden_files, "{variant} granted");
            assert_eq!(skipped, 2, "{variant}");
        }
        // Exact permissive first, folded later: still locked
        // restrictive.
        let (s, _) = ExplorerSettings::from_text(
            "explorer.show_hidden_files=true\nEXPLORER.SHOW_HIDDEN_FILES=true\n",
        )
        .unwrap();
        assert!(!s.options.show_hidden_files);
        // Wrong-typed exact values fail closed to restrictive,
        // including fields whose default is permissive.
        let (s, skipped) = ExplorerSettings::from_text(
            "explorer.search_include_subfolders=yes\n\
             explorer.recent_files_in_quick_access=1\n\
             explorer.default_open_location=QUICK-ACCESS\n\
             explorer.show_nav_pane=TRUE\n",
        )
        .unwrap();
        assert!(!s.options.search_include_subfolders);
        assert!(!s.options.recent_files_in_quick_access);
        assert_eq!(s.options.default_open_location, DefaultOpenLocation::ThisPc);
        assert!(!s.options.show_nav_pane);
        assert_eq!(skipped, 4);
        // Duplicates resolve most-restrictive in either order;
        // benign exact permissive duplicates stand.
        for text in [
            "explorer.show_hidden_files=true\nexplorer.show_hidden_files=false\n",
            "explorer.show_hidden_files=false\nexplorer.show_hidden_files=true\n",
        ] {
            let (s, _) = ExplorerSettings::from_text(text).unwrap();
            assert!(!s.options.show_hidden_files, "{text}");
        }
        let (s, skipped) = ExplorerSettings::from_text(
            "explorer.show_hidden_files=true\nexplorer.show_hidden_files=true\n",
        )
        .unwrap();
        assert!(s.options.show_hidden_files);
        assert_eq!(skipped, 1);
        // Invisible-padded variant key still judges and locks.
        let padded = format!(
            "explorer{}.show_hidden_files=true\nexplorer.show_hidden_files=true\n",
            "\u{200b}".repeat(300)
        );
        let (s, _) = ExplorerSettings::from_text(&padded).unwrap();
        assert!(!s.options.show_hidden_files);
        // Protective-true fields: restrictive is true.
        let (s, _) = ExplorerSettings::from_text(
            "explorer.show_file_extensions=true\nexplorer.show_file_extensions=false\n\
             explorer.launch_folder_windows_separate_process=junk\n",
        )
        .unwrap();
        assert!(s.options.show_file_extensions);
        assert!(s.options.launch_folder_windows_separate_process);
    }

    #[test]
    fn aggregate_budgets_fail_closed() {
        // Line flood after a permissive line: restrictive whole
        // posture, no folder views, every line skipped.
        let mut text = String::from(
            "explorer.show_hidden_files=true\nexplorer.folder_view=/docs:icons:name:true\n",
        );
        for _ in 0..9000 {
            text.push_str("# filler\n");
        }
        let (s, skipped) = ExplorerSettings::from_text(&text).unwrap();
        assert_eq!(s.options, ExplorerOptions::restrictive());
        assert!(s.folder_views.entries.is_empty());
        assert_eq!(skipped, 9002);
        // Over-long line naming a known scalar locks it.
        let long = format!(
            "explorer.show_hidden_files=true\nexplorer.show_hidden_files={}\n",
            "x".repeat(5000)
        );
        let (s, skipped) = ExplorerSettings::from_text(&long).unwrap();
        assert!(!s.options.show_hidden_files);
        assert_eq!(skipped, 1);
        // Claimed folder-view flood exhausts the aggregate
        // claim budget and fails closed.
        let mut text = String::from("explorer.show_hidden_files=true\n");
        for i in 0..2100 {
            text.push_str(&format!("explorer.folder_view=/f{i}:icons:name:true\n"));
        }
        let (s, skipped) = ExplorerSettings::from_text(&text).unwrap();
        assert_eq!(s.options, ExplorerOptions::restrictive());
        assert!(s.folder_views.entries.is_empty());
        assert!(skipped > 0);
    }

    #[test]
    fn serializer_bounded_reparse_no_injection() {
        // Forged entries: injection, invisible, duplicate, and
        // flood entries never reach the text form; reparse is
        // exact with nothing skipped.
        let mut s = ExplorerSettings::default();
        let entry = |path: &str| FolderViewEntry {
            path: path.into(),
            view_mode: FolderViewMode::Icons,
            sort_key: SortKey::Name,
            ascending: true,
        };
        s.folder_views
            .entries
            .push(entry("/docs\nexplorer.show_hidden_files=true"));
        s.folder_views.entries.push(entry("/docs\u{202e}evil"));
        s.folder_views.entries.push(entry("/real:dir=name%3A"));
        s.folder_views.entries.push(entry("/real:dir=name%3A"));
        for i in 0..5000 {
            s.folder_views.entries.push(entry(&format!("/flood{i}")));
        }
        let text = s.to_text();
        assert!(text.len() <= MAX_TEXT_BYTES, "{}", text.len());
        assert!(!text.contains("show_hidden_files=true\nexplorer.folder_view=/docs"));
        let (back, skipped) = ExplorerSettings::from_text(&text).unwrap();
        assert_eq!(skipped, 0, "{text}");
        assert!(!back.options.show_hidden_files);
        assert!(back.folder_views.entries.len() <= MAX_FOLDER_VIEWS);
        assert_eq!(
            back.folder_views.recall("/real:dir=name%3A").unwrap().path,
            "/real:dir=name%3A"
        );
        // Benign twin round-trips exactly.
        let mut benign = ExplorerSettings::default();
        benign.options.show_hidden_files = true;
        benign
            .folder_views
            .remember(
                "/home/sam/my docs",
                FolderViewMode::Tiles,
                SortKey::Size,
                false,
            )
            .unwrap();
        let (back, skipped) = ExplorerSettings::from_text(&benign.to_text()).unwrap();
        assert_eq!(skipped, 0);
        assert_eq!(back, benign);
    }

    #[test]
    fn folder_view_folded_claim_and_oversized_segment() {
        // Folded folder_view claims the path but grants nothing;
        // the exact twin after it is refused.
        let (s, skipped) = ExplorerSettings::from_text(
            "EXPLORER.FOLDER_VIEW=/docs:icons:name:true\n\
             explorer.folder_view=/docs:details:name:true\n",
        )
        .unwrap();
        assert!(s.folder_views.recall("/docs").is_none());
        assert_eq!(skipped, 2);
        // Oversized path segment is skipped without a claim
        // clone; a later valid entry still applies.
        let text = format!(
            "explorer.folder_view=/{}:icons:name:true\n\
             explorer.folder_view=/ok:icons:name:true\n",
            "x".repeat(4000)
        );
        let (s, skipped) = ExplorerSettings::from_text(&text).unwrap();
        assert_eq!(skipped, 1);
        assert!(s.folder_views.recall("/ok").is_some());
        // Malformed over-long folder_view row claims its path.
        let text = format!(
            "explorer.folder_view=/docs:icons:name:{}\n\
             explorer.folder_view=/docs:details:name:true\n",
            "x".repeat(5000)
        );
        let (s, skipped) = ExplorerSettings::from_text(&text).unwrap();
        assert!(s.folder_views.recall("/docs").is_none());
        assert_eq!(skipped, 2);
    }

    #[test]
    fn executor_argv_judged_and_backlog_named() {
        // Every OS leg: argv is fixed literals / bool-derived,
        // clean, bounded, from the expected program allowlist.
        for (os, programs) in [
            (OsKind::Linux, &["gsettings"][..]),
            (OsKind::Windows, &["reg"][..]),
            (OsKind::MacOs, &["defaults"][..]),
        ] {
            for options in [ExplorerOptions::default(), ExplorerOptions::restrictive()] {
                let out = apply_explorer_options_host_with(
                    &crate::settings_backends::MockRunner::new(),
                    os,
                    &options,
                );
                assert!(!out.attempted.is_empty());
                for argv in &out.attempted {
                    assert!(programs.contains(&argv[0].as_str()), "{argv:?}");
                    for arg in argv {
                        assert!(arg.len() <= 256, "{arg}");
                        assert!(
                            !arg.chars().any(|c| c.is_control() || is_invisible_char(c)),
                            "{arg:?}"
                        );
                    }
                }
            }
        }
        assert!(TESTING_BACKLOG_OWED.contains("chief/hardware"));
        assert!(TESTING_BACKLOG_OWED.contains("not claimed"));
    }
}
