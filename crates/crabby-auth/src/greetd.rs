//! greetd IPC client subset: framing, JSON codec, PAM conversation
//! state machine and a blocking Unix-socket transport.
//!
//! **Default-off.** This module only exists with the `greetd-ipc`
//! cargo feature, which no shipped binary enables. It is the
//! implementation subset called for by
//! `docs/LOGIN_LOCK_INTEGRATION.md` step 2 ("greetd greeter behind
//! a default-off feature"), and it deliberately does **not** wire
//! the preview greeter UI to it: the preview discards typed
//! characters (length-only entry), so there is no secure entry
//! buffer to hand a secret to this code yet. Enabling the feature
//! in a greeter binary still requires the security design review
//! in that document (zeroizing/`mlock`ed entry buffer, greeter
//! session setup, recovery path) — this module is the protocol
//! half, reviewed/tested in isolation, not a login screen.
//!
//! Protocol (greetd-ipc(7)): Unix stream socket at `$GREETD_SOCK`,
//! each message a native-byte-order `u32` payload length followed
//! by a UTF-8 JSON object. Requests: `create_session`,
//! `post_auth_message_response`, `start_session`, `cancel_session`.
//! Responses: `success`, `error` (`auth_error` | `error`), and
//! `auth_message` (`visible` | `secret` | `info` | `error`) — the
//! PAM conversation relayed by greetd. Authentication itself is
//! PAM inside greetd; this client only relays prompts/answers and
//! never verifies anything, stores a credential, or logs one.
//!
//! Secret handling: a secret answer lives in [`SecretAnswer`]
//! (no `Clone`/`Display`, redacted `Debug`, wiped on drop/clear),
//! is encoded into a frame that the transport wipes immediately
//! after writing, and is consumed by value so it cannot be
//! replayed by accident. This is *not* `mlock`ed memory and the
//! JSON frame is a plain heap buffer while it exists — see the
//! design doc for what a production greeter still owes.

use std::fmt;
use std::io::{self, Read, Write};

/// Largest greetd payload we will read or write. Real messages are
/// a few hundred bytes; the cap stops a hostile/buggy peer from
/// making the greeter allocate unbounded memory before login.
pub const MAX_PAYLOAD: usize = 256 * 1024;
const MAX_USERNAME: usize = 256;
const MAX_ANSWER: usize = 8 * 1024;
const MAX_CMD_ARGS: usize = 64;
const MAX_ENV: usize = 64;
/// PAM conversations are a handful of prompts. A peer that keeps
/// prompting is looping or hostile; cap prompts (and secret
/// prompts) so the user is not milked for credentials forever.
const MAX_PROMPTS: usize = 32;
/// Secret prompts per attempt: password + OTP + PIN is a
/// generous PAM stack. A stack that re-prompts secret
/// within one create_session is milking guesses inside a
/// single faillock attempt; cap it separately from the
/// total prompt cap.
const MAX_SECRET_PROMPTS: usize = 4;
const MAX_MESSAGE_LEN: usize = 4096;
const MAX_FIELDS: usize = 16;

// ---------- secret answer ----------

/// A secret PAM answer (password, OTP, smartcard PIN). Wiped on
/// drop, never printable. Construct it at the input boundary and
/// hand it straight to [`GreetdClient::post_answer`]; do not keep
/// a second copy in UI state.
pub struct SecretAnswer {
    bytes: Vec<u8>,
}

impl SecretAnswer {
    pub fn new() -> Self {
        SecretAnswer {
            bytes: Vec::with_capacity(MAX_ANSWER),
        }
    }
    /// Append one typed character. Returns false past the answer
    /// cap (the character is not stored).
    pub fn push(&mut self, c: char) -> bool {
        if c.is_control()
            || crate::is_format_spoof(c)
            || self.bytes.len() + c.len_utf8() > MAX_ANSWER
        {
            return false;
        }
        let mut buf = [0u8; 4];
        let len = c.len_utf8();
        c.encode_utf8(&mut buf);
        // Extend from the stack buffer directly: an owned
        // copy per character left unwiped heap fragments.
        self.bytes.extend_from_slice(&buf[..len]);
        wipe(&mut buf);
        true
    }
    pub fn backspace(&mut self) -> bool {
        // Remove one UTF-8 scalar: pop continuation bytes, then
        // the lead byte, wiping as we go.
        if self.bytes.is_empty() {
            return false;
        }
        while let Some(b) = self.bytes.pop() {
            if b & 0xC0 != 0x80 {
                break;
            }
        }
        // Popped secret bytes live on in spare capacity.
        wipe_spare(&mut self.bytes);
        true
    }
    pub fn clear(&mut self) {
        wipe(&mut self.bytes);
        self.bytes.clear();
        wipe_spare(&mut self.bytes);
    }
    /// Character count for masked-dot rendering (never content).
    pub fn char_len(&self) -> usize {
        std::str::from_utf8(&self.bytes)
            .map(|s| s.chars().count())
            .unwrap_or(0)
    }
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    fn as_str(&self) -> &str {
        // Only built from chars, so always valid UTF-8.
        std::str::from_utf8(&self.bytes).unwrap_or("")
    }
}

impl Default for SecretAnswer {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SecretAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // No length: masked-dot count is UI state, not log data.
        write!(f, "SecretAnswer(<redacted>)")
    }
}

impl Drop for SecretAnswer {
    fn drop(&mut self) {
        wipe(&mut self.bytes);
        // Bytes popped by backspace live on in spare capacity.
        wipe_spare(&mut self.bytes);
    }
}

/// Wipe a Vec's spare capacity (where popped/shrunk secret bytes
/// otherwise survive until the allocation is reused).
fn wipe_spare(bytes: &mut Vec<u8>) {
    for slot in bytes.spare_capacity_mut() {
        // SAFETY: slot is valid, uniquely borrowed memory.
        unsafe { std::ptr::write_volatile(slot.as_mut_ptr(), 0) };
    }
    std::hint::black_box(bytes);
}

fn wipe_string(s: &mut String) {
    // SAFETY: overwriting existing bytes in place; cleared after.
    unsafe { wipe(s.as_bytes_mut()) };
    s.clear();
    let mut v = std::mem::take(s).into_bytes();
    wipe_spare(&mut v);
}

/// Best-effort wipe that the compiler may not elide.
pub fn wipe(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: b is a valid, uniquely borrowed byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::hint::black_box(bytes);
}

// ---------- messages ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMessageKind {
    /// Answer is shown while typing (e.g. username re-prompt).
    Visible,
    /// Answer is secret (password/OTP/PIN): masked entry.
    Secret,
    /// Informative only; answer with no response.
    Info,
    /// Error text from PAM; answer with no response.
    Error,
}

impl AuthMessageKind {
    pub fn needs_answer(self) -> bool {
        matches!(self, AuthMessageKind::Visible | AuthMessageKind::Secret)
    }
    fn from_wire(s: &str) -> Option<Self> {
        Some(match s {
            "visible" => AuthMessageKind::Visible,
            "secret" => AuthMessageKind::Secret,
            "info" => AuthMessageKind::Info,
            "error" => AuthMessageKind::Error,
            _ => return None,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum GreetdErrorKind {
    /// Authentication failed (wrong credential, expired, …).
    /// Not fatal to greetd; the attempt is over.
    Auth,
    /// General greetd/PAM error.
    General,
    /// Unrecognised `error_type`: treated as a general failure
    /// (fail closed), kept for diagnostics.
    Unknown(String),
}

/// Not `Clone`: peer message/description text must not be
/// copied around (and left as residue) by accident.
#[derive(PartialEq, Eq)]
pub enum GreetdResponse {
    Success,
    Error {
        kind: GreetdErrorKind,
        description: String,
    },
    AuthMessage {
        kind: AuthMessageKind,
        message: String,
    },
}

/// One answer to an `auth_message`. The variant must match the
/// prompt kind; the conversation machine enforces that so a
/// secret can never be sent as a visible answer or vice versa.
pub enum AuthAnswer {
    /// For `info`/`error` prompts.
    None,
    Visible(String),
    Secret(SecretAnswer),
}

impl Drop for AuthAnswer {
    fn drop(&mut self) {
        // A visible answer can still be a credential typed
        // into the wrong prompt; wipe it on every drop path,
        // not only the ones the transport remembers. (The
        // secret variant wipes via `SecretAnswer`.)
        if let AuthAnswer::Visible(s) = self {
            wipe_string(s);
        }
    }
}

impl fmt::Debug for AuthAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthAnswer::None => write!(f, "AuthAnswer::None"),
            AuthAnswer::Visible(_) => write!(f, "AuthAnswer::Visible(<redacted>)"),
            AuthAnswer::Secret(s) => write!(f, "AuthAnswer::Secret({s:?})"),
        }
    }
}

impl fmt::Debug for GreetdResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Success => write!(f, "GreetdResponse::Success"),
            Self::Error { kind, .. } => {
                write!(
                    f,
                    "GreetdResponse::Error {{ kind: {kind:?}, description: <redacted> }}"
                )
            }
            Self::AuthMessage { kind, .. } => {
                write!(
                    f,
                    "GreetdResponse::AuthMessage {{ kind: {kind:?}, message: <redacted> }}"
                )
            }
        }
    }
}

enum GreetdRequest {
    CreateSession { username: String },
    PostAnswer(AuthAnswer),
    StartSession { cmd: Vec<String>, env: Vec<String> },
    CancelSession,
}

impl Drop for GreetdRequest {
    fn drop(&mut self) {
        // Every exit path wipes, including encode errors
        // returned before the transport's explicit wipe.
        match self {
            GreetdRequest::CreateSession { username } => wipe_string(username),
            GreetdRequest::StartSession { cmd, env } => {
                for s in cmd.iter_mut().chain(env.iter_mut()) {
                    wipe_string(s);
                }
            }
            // PostAnswer wipes via AuthAnswer/SecretAnswer.
            GreetdRequest::PostAnswer(_) | GreetdRequest::CancelSession => {}
        }
    }
}

// ---------- errors ----------

#[derive(Debug)]
pub enum GreetdError {
    /// Caller/state-machine misuse (wrong transition, bad input).
    /// Nothing was sent.
    Invalid(String),
    /// Peer sent something unparseable or out of sequence.
    /// Fail closed: the attempt is dead.
    Protocol(String),
    Io(io::Error),
}

impl fmt::Display for GreetdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GreetdError::Invalid(m) => write!(f, "invalid greetd request: {m}"),
            GreetdError::Protocol(m) => write!(f, "greetd protocol error: {m}"),
            GreetdError::Io(e) => write!(f, "greetd socket error: {e}"),
        }
    }
}
impl std::error::Error for GreetdError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            GreetdError::Io(e) => Some(e),
            GreetdError::Invalid(_) | GreetdError::Protocol(_) => None,
        }
    }
}
impl From<io::Error> for GreetdError {
    fn from(e: io::Error) -> Self {
        GreetdError::Io(e)
    }
}

type Result<T> = std::result::Result<T, GreetdError>;

// ---------- JSON encode (requests) ----------

fn json_escape_into(out: &mut String, s: &str) {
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
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn validate_username(username: &str) -> Result<()> {
    let part_ok = |part: &str| {
        !part.is_empty()
            && part.len() <= 64
            && part
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            && !part.contains("..")
            && !part.ends_with(['.', '_', '-'])
    };
    let ok = username.len() <= MAX_USERNAME
        && username.is_ascii()
        && match username.split_once('@') {
            Some((user, domain)) => !domain.contains('@') && part_ok(user) && part_ok(domain),
            None => part_ok(username),
        };
    if !ok {
        return Err(GreetdError::Invalid("username shape invalid".into()));
    }
    Ok(())
}

fn validate_start(cmd: &[String], env: &[String]) -> Result<()> {
    if cmd.is_empty() || cmd.len() > MAX_CMD_ARGS || cmd[0].is_empty() {
        return Err(GreetdError::Invalid(
            "start_session needs a non-empty command".into(),
        ));
    }
    // The session command must be an absolute path: a relative
    // name would be resolved against a PATH the greeter does not
    // control at login time.
    if !cmd[0].starts_with('/')
        || cmd[0]
            .split('/')
            .skip(1)
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(GreetdError::Invalid(
            "start_session command must be a clean absolute path".into(),
        ));
    }
    if cmd.iter().any(|a| {
        a.len() > 4096
            || a.chars()
                .any(|c| c.is_control() || crate::is_format_spoof(c))
    }) || env.len() > MAX_ENV
    {
        return Err(GreetdError::Invalid("bad start_session arguments".into()));
    }
    // Individually-legal entries can still overflow the frame
    // cap in total (with JSON escaping); refuse up front so
    // encode cannot fail after the state machine advanced.
    let escaped_len = cmd.iter().chain(env.iter()).fold(64usize, |acc, s| {
        acc.saturating_add(s.len().saturating_mul(6).saturating_add(3))
    });
    if escaped_len > MAX_PAYLOAD {
        return Err(GreetdError::Invalid(
            "start_session frame exceeds payload cap".into(),
        ));
    }
    let mut seen_keys: Vec<&str> = Vec::new();
    for entry in env {
        // Env values can carry tokens: never echo an entry into
        // an error that may be logged or displayed.
        let (key, value) = entry
            .split_once('=')
            .ok_or_else(|| GreetdError::Invalid("env entry is not KEY=VALUE".into()))?;
        let mut chars = key.chars();
        let key_ok = key.len() <= 64
            && chars
                .next()
                .map(|c| c.is_ascii_alphabetic() || c == '_')
                .unwrap_or(false)
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        // Loader-injection variables must never be settable
        // through the greeter session environment.
        // Identity/session variables belong to greetd/PAM, not
        // the greeter: setting PATH/HOME/USER/SHELL or the
        // session-bus/display addresses would let the greeter
        // redirect the authenticated session it starts.
        // Interpreter/loader search paths and option vars are
        // code execution by another name (PYTHONPATH,
        // NODE_OPTIONS, JAVA_TOOL_OPTIONS, askpass helpers,
        // git config injection); XDG base dirs redirect where
        // the session loads config/autostart from, like HOME.
        let loader_var = key.starts_with("LD_")
            || key.starts_with("DYLD_")
            || key.starts_with("PAM_")
            || key.starts_with("GIT_")
            || key.starts_with("MALLOC_")
            || key.starts_with("XDG_")
            || key.starts_with("SYSTEMD_")
            || key.starts_with("DBUS_")
            || key.starts_with("QT_")
            || key.starts_with("GTK_")
            || key.starts_with("GIO_")
            || key.starts_with("VK_")
            || key.starts_with("OPENSSL_")
            || key.starts_with("KRB5")
            || key.starts_with("SUDO_")
            || key.starts_with("LUA_")
            || key.starts_with("MAGICK_")
            || key.starts_with("ANSIBLE_")
            || key.starts_with("FZF_")
            || key.starts_with("SDL_")
            || key.starts_with("PYTHON")
            || key.starts_with("NODE_")
            || key.starts_with("PERL")
            || key.starts_with("RUBY")
            || key.starts_with("JAVA")
            || key.starts_with("DOTNET_")
            || key.starts_with("CORECLR_")
            || key.starts_with("AWS_")
            || key.starts_with("PROMPT_")
            || key.starts_with("ERL_")
            || key.starts_with("ASAN_")
            || key.starts_with("UBSAN_")
            || key.starts_with("MSAN_")
            || key.starts_with("TSAN_")
            || key.starts_with("LSAN_")
            || key.starts_with("NPM_CONFIG_")
            || key.starts_with("npm_config_")
            || key.starts_with("CARGO_")
            || key.starts_with("GBM_")
            || key.starts_with("__EGL")
            || key.starts_with("VDPAU_")
            || key.starts_with("GCOV_")
            || key.starts_with("RUST")
            || key.starts_with("GOOGLE_")
            || key.starts_with("EGL_")
            || key.starts_with("MESA_")
            || key.starts_with("LIBGL_")
            || key.starts_with("PIPEWIRE_")
            || key.starts_with("ALSA_")
            || key.starts_with("FONTCONFIG_")
            || key.starts_with("XCURSOR_")
            || key.starts_with("XKB_")
            || key.starts_with("PKG_CONFIG_")
            || key.starts_with("PIP_")
            || key.starts_with("LISTEN_")
            || key.starts_with("GST_")
            || key.starts_with("GDK_")
            || key.starts_with("WEBKIT_")
            || key.starts_with("MOZ_")
            || key.starts_with("CHROME_")
            || key.starts_with("ELECTRON_")
            || matches!(
                key,
                "IFS"
                    | "ENV"
                    | "BASH_ENV"
                    | "ZDOTDIR"
                    | "PATH"
                    | "HOME"
                    | "USER"
                    | "LOGNAME"
                    | "SHELL"
                    | "GREETD_SOCK"
                    | "DISPLAY"
                    | "WAYLAND_DISPLAY"
                    | "WAYLAND_SOCKET"
                    | "DBUS_SESSION_BUS_ADDRESS"
                    | "DBUS_SYSTEM_BUS_ADDRESS"
                    | "AT_SPI_BUS_ADDRESS"
                    | "XDG_RUNTIME_DIR"
                    | "XDG_CONFIG_HOME"
                    | "XDG_DATA_HOME"
                    | "XDG_CACHE_HOME"
                    | "XDG_STATE_HOME"
                    | "XDG_CONFIG_DIRS"
                    | "XDG_DATA_DIRS"
                    | "SSH_AUTH_SOCK"
                    | "SESSION_MANAGER"
                    | "PYTHONPATH"
                    | "PYTHONSTARTUP"
                    | "PYTHONHOME"
                    | "NODE_OPTIONS"
                    | "NODE_PATH"
                    | "RUBYLIB"
                    | "RUBYOPT"
                    | "PERL5LIB"
                    | "PERL5OPT"
                    | "LUA_PATH"
                    | "LUA_CPATH"
                    | "JAVA_TOOL_OPTIONS"
                    | "_JAVA_OPTIONS"
                    | "JDK_JAVA_OPTIONS"
                    | "GIT_SSH"
                    | "GIT_SSH_COMMAND"
                    | "GIT_ASKPASS"
                    | "SSH_ASKPASS"
                    | "SUDO_ASKPASS"
                    | "GLIBC_TUNABLES"
                    | "GCONV_PATH"
                    | "LOCPATH"
                    | "NLSPATH"
                    | "GTK_MODULES"
                    | "GTK_PATH"
                    | "QT_PLUGIN_PATH"
                    | "QT_QPA_PLATFORM_PLUGIN_PATH"
                    | "GST_PLUGIN_PATH"
                    | "GST_PLUGIN_SYSTEM_PATH"
                    | "OPENSSL_CONF"
                    | "OPENSSL_MODULES"
                    | "LESSOPEN"
                    | "LESSCLOSE"
                    | "ELECTRON_RUN_AS_NODE"
                    | "SSLKEYLOGFILE"
                    | "BROWSER"
                    | "EDITOR"
                    | "VISUAL"
                    | "PAGER"
                    | "GIT_EXTERNAL_DIFF"
                    | "GIT_PAGER"
                    | "MANPAGER"
                    | "TERMINFO"
                    | "TERMINFO_DIRS"
                    | "HOSTALIASES"
                    | "RESOLV_HOST_CONF"
                    | "TZDIR"
                    | "TMPDIR"
                    | "XAUTHORITY"
                    | "ICEAUTHORITY"
                    | "GNUPGHOME"
                    | "SSL_CERT_FILE"
                    | "SSL_CERT_DIR"
                    | "CLASSPATH"
                    | "MAVEN_OPTS"
                    | "GRADLE_OPTS"
                    | "GEM_HOME"
                    | "GEM_PATH"
                    | "DOCKER_HOST"
                    | "KUBECONFIG"
                    | "CARGO_HOME"
                    | "RUSTUP_HOME"
                    | "HISTFILE"
                    | "INPUTRC"
                    | "FPATH"
                    | "NOTIFY_SOCKET"
                    | "LISTEN_FDS"
                    | "LISTEN_PID"
                    | "DESKTOP_SESSION"
                    | "PULSE_SERVER"
                    | "PIPEWIRE_REMOTE"
                    | "FONTCONFIG_FILE"
                    | "PHPRC"
                    | "PHP_INI_SCAN_DIR"
                    | "R_PROFILE_USER"
                    | "ERL_FLAGS"
                    | "GOFLAGS"
                    | "RUSTC_WRAPPER"
                    | "MAKEFLAGS"
                    | "FCEDIT"
                    | "TERMCAP"
                    | "LOCALE_ARCHIVE"
                    | "RANDFILE"
                    | "QML2_IMPORT_PATH"
                    | "GST_PLUGIN_SCANNER"
                    | "GDK_PIXBUF_MODULE_FILE"
                    | "LIBVA_DRIVERS_PATH"
                    | "PROMPT_COMMAND"
                    | "TCLLIBPATH"
                    | "R_PROFILE"
                    | "R_ENVIRON"
                    | "LLVM_PROFILE_FILE"
                    | "MFLAGS"
                    | "RUSTFLAGS"
                    | "RUSTDOCFLAGS"
                    | "VIRTUAL_ENV"
                    | "GOPATH"
                    | "GOENV"
                    | "GOROOT"
                    | "HTTP_PROXY"
                    | "HTTPS_PROXY"
                    | "ALL_PROXY"
                    | "FTP_PROXY"
                    | "http_proxy"
                    | "https_proxy"
                    | "all_proxy"
                    | "ftp_proxy"
                    | "NO_PROXY"
                    | "no_proxy"
                    | "REQUESTS_CA_BUNDLE"
                    | "CURL_CA_BUNDLE"
                    | "NODE_EXTRA_CA_CERTS"
                    | "GIT_SSL_CAINFO"
                    | "CONDA_PREFIX"
                    | "PYENV_ROOT"
                    | "NVM_DIR"
                    | "VOLTA_HOME"
                    | "ASDF_DIR"
                    | "MISE_DATA_DIR"
                    | "SDKMAN_DIR"
                    | "ANDROID_HOME"
                    | "ANDROID_SDK_ROOT"
                    | "JAVA_HOME"
                    | "OPENSSL_DIR"
                    | "PKG_CONFIG_PATH"
                    | "ACLOCAL_PATH"
                    | "CMAKE_PREFIX_PATH"
                    | "MESON_PACKAGE_CACHE_DIR"
                    | "VCPKG_ROOT"
                    | "CONAN_HOME"
                    | "OCL_ICD_VENDORS"
                    | "CPATH"
                    | "C_INCLUDE_PATH"
                    | "CPLUS_INCLUDE_PATH"
                    | "LIBRARY_PATH"
                    | "CC"
                    | "CXX"
                    | "RIPGREP_CONFIG_PATH"
                    | "CURL_HOME"
                    | "WGETRC"
                    | "DOCKER_CONFIG"
                    | "GOPROXY"
                    | "GOTOOLCHAIN"
                    | "GNUTLS_SYSTEM_PRIORITY_FILE"
                    | "PULSE_CLIENTCONFIG"
                    | "LESS"
                    | "TZ"
                    | "PWD"
                    | "OLDPWD"
                    | "USERNAME"
                    | "HOSTNAME"
                    | "CREDENTIALS_DIRECTORY"
                    | "INVOCATION_ID"
                    | "JOURNAL_STREAM"
                    | "MANPATH"
                    | "INFOPATH"
                    | "GPG_TTY"
                    | "SSH_TTY"
                    | "WINDOWID"
                    | "COLORTERM"
            );
        let allowed = key == "TERM"
            || key == "LANG"
            || key == "LANGUAGE"
            || key == "XDG_SESSION_TYPE"
            || (key.starts_with("LC_")
                && key.len() > 3
                && key.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'));
        let locale_value_ok = !allowed
            || key == "XDG_SESSION_TYPE"
            || (!value.is_empty()
                && value.len() <= 128
                && value.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@' | b':')
                }));
        if !key_ok
            || !allowed
            || !locale_value_ok
            || (loader_var && key != "XDG_SESSION_TYPE")
            || (key == "XDG_SESSION_TYPE"
                && !matches!(value, "wayland" | "x11" | "tty" | "mir" | "unspecified"))
            || entry.len() > 8192
            || entry
                .chars()
                .any(|c| c.is_control() || crate::is_format_spoof(c))
            || seen_keys.contains(&key)
        {
            return Err(GreetdError::Invalid(
                "env entry has an invalid, duplicate or loader key".into(),
            ));
        }
        seen_keys.push(key);
    }
    Ok(())
}

fn encode_request(req: &GreetdRequest) -> Result<Vec<u8>> {
    // Size the buffer to the request (escaped worst case)
    // instead of preallocating the 256 KiB payload cap for
    // every cancel: pre-login memory churn, and a realloc
    // would copy a secret frame.
    let capacity = match req {
        GreetdRequest::CreateSession { username } => {
            username.len().saturating_mul(6).saturating_add(64)
        }
        GreetdRequest::PostAnswer(AuthAnswer::Visible(v)) => {
            v.len().saturating_mul(6).saturating_add(64)
        }
        GreetdRequest::PostAnswer(AuthAnswer::Secret(v)) => {
            v.bytes.len().saturating_mul(6).saturating_add(64)
        }
        GreetdRequest::PostAnswer(AuthAnswer::None) => 64,
        GreetdRequest::StartSession { cmd, env } => cmd
            .iter()
            .chain(env.iter())
            .fold(64usize, |a, s| a.saturating_add(s.len() * 6 + 3)),
        GreetdRequest::CancelSession => 64,
    }
    .min(MAX_PAYLOAD);
    let mut json = String::with_capacity(capacity);
    match req {
        GreetdRequest::CreateSession { username } => {
            validate_username(username)?;
            json.push_str("{\"type\":\"create_session\",\"username\":");
            json_escape_into(&mut json, username);
            json.push('}');
        }
        GreetdRequest::PostAnswer(answer) => {
            json.push_str("{\"type\":\"post_auth_message_response\"");
            match answer {
                AuthAnswer::None => {}
                AuthAnswer::Visible(s) => {
                    if s.len() > MAX_ANSWER
                        || s.chars()
                            .any(|c| c.is_control() || crate::is_format_spoof(c))
                    {
                        return Err(GreetdError::Invalid(
                            "visible answer too long/control".into(),
                        ));
                    }
                    json.push_str(",\"response\":");
                    json_escape_into(&mut json, s);
                }
                AuthAnswer::Secret(s) => {
                    json.push_str(",\"response\":");
                    json_escape_into(&mut json, s.as_str());
                }
            }
            json.push('}');
        }
        GreetdRequest::StartSession { cmd, env } => {
            validate_start(cmd, env)?;
            json.push_str("{\"type\":\"start_session\",\"cmd\":[");
            for (i, arg) in cmd.iter().enumerate() {
                if i > 0 {
                    json.push(',');
                }
                json_escape_into(&mut json, arg);
            }
            json.push_str("],\"env\":[");
            for (i, entry) in env.iter().enumerate() {
                if i > 0 {
                    json.push(',');
                }
                json_escape_into(&mut json, entry);
            }
            json.push_str("]}");
        }
        GreetdRequest::CancelSession => {
            json.push_str("{\"type\":\"cancel_session\"}");
        }
    }
    if json.len() > MAX_PAYLOAD {
        // The frame may carry a secret/env token: wipe before
        // returning, as on the success path below.
        let mut json_bytes = json.into_bytes();
        wipe(&mut json_bytes);
        wipe_spare(&mut json_bytes);
        return Err(GreetdError::Invalid("request exceeds payload cap".into()));
    }
    let mut frame = Vec::with_capacity(4 + json.len());
    frame.extend_from_slice(&(json.len() as u32).to_ne_bytes());
    frame.extend_from_slice(json.as_bytes());
    // The intermediate String may hold a secret; wipe it.
    let mut json_bytes = json.into_bytes();
    wipe(&mut json_bytes);
    wipe_spare(&mut json_bytes);
    Ok(frame)
}

// ---------- JSON decode (responses: flat string-valued object) ----------

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn ws(&mut self) {
        self.pos = foundation::text::skip_ws(self.bytes, self.pos);
    }
    fn expect(&mut self, b: u8) -> Result<()> {
        self.ws();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b {
            self.pos += 1;
            Ok(())
        } else {
            Err(GreetdError::Protocol(format!(
                "expected {:?} at byte {}",
                b as char, self.pos
            )))
        }
    }
    fn string(&mut self) -> Result<String> {
        // Legit field values are at most MAX_MESSAGE_LEN;
        // pre-size so parsing one never reallocates (a realloc
        // copies peer text into a freed chunk). Oversized
        // strings still parse, bounded by the payload cap,
        // and are refused by the field checks.
        let mut out = String::with_capacity(MAX_MESSAGE_LEN);
        match self.string_into(&mut out) {
            Ok(()) => Ok(out),
            Err(e) => {
                wipe_string(&mut out);
                Err(e)
            }
        }
    }
    fn string_into(&mut self, out: &mut String) -> Result<()> {
        self.ws();
        if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
            return Err(GreetdError::Protocol("expected JSON string".into()));
        }
        self.pos += 1;
        loop {
            if self.pos >= self.bytes.len() {
                return Err(GreetdError::Protocol("unterminated JSON string".into()));
            }
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(()),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err(GreetdError::Protocol("unterminated escape".into()));
                    }
                    let e = self.bytes[self.pos];
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => out.push(self.unicode_escape()?),
                        _ => return Err(GreetdError::Protocol("invalid JSON escape".into())),
                    }
                }
                0x00..=0x1f => {
                    return Err(GreetdError::Protocol(
                        "control character in JSON string".into(),
                    ))
                }
                _ => {
                    // Copy the whole UTF-8 scalar (input already
                    // validated as UTF-8 before parsing).
                    let start = self.pos - 1;
                    let len = utf8_len(b);
                    let end = (start + len).min(self.bytes.len());
                    match std::str::from_utf8(&self.bytes[start..end]) {
                        Ok(s) => {
                            out.push_str(s);
                            self.pos = end;
                        }
                        Err(_) => return Err(GreetdError::Protocol("invalid UTF-8".into())),
                    }
                }
            }
            if out.len() > MAX_PAYLOAD {
                return Err(GreetdError::Protocol("JSON string too long".into()));
            }
        }
    }
    fn hex4(&mut self) -> Result<u32> {
        if self.pos + 4 > self.bytes.len() {
            return Err(GreetdError::Protocol("short \\u escape".into()));
        }
        let mut v = 0u32;
        for i in 0..4 {
            let c = self.bytes[self.pos + i] as char;
            let d = c
                .to_digit(16)
                .ok_or_else(|| GreetdError::Protocol("bad \\u escape".into()))?;
            v = v * 16 + d;
        }
        self.pos += 4;
        Ok(v)
    }
    fn unicode_escape(&mut self) -> Result<char> {
        let hi = self.hex4()?;
        if (0xD800..0xDC00).contains(&hi) {
            // High surrogate: a low one must follow.
            if self.pos + 2 <= self.bytes.len()
                && self.bytes[self.pos] == b'\\'
                && self.bytes[self.pos + 1] == b'u'
            {
                self.pos += 2;
                let lo = self.hex4()?;
                if (0xDC00..0xE000).contains(&lo) {
                    let cp = 0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00);
                    return char::from_u32(cp)
                        .ok_or_else(|| GreetdError::Protocol("bad surrogate pair".into()));
                }
            }
            return Err(GreetdError::Protocol("lone high surrogate".into()));
        }
        if (0xDC00..0xE000).contains(&hi) {
            return Err(GreetdError::Protocol("lone low surrogate".into()));
        }
        char::from_u32(hi).ok_or_else(|| GreetdError::Protocol("bad \\u codepoint".into()))
    }
}

fn utf8_len(lead: u8) -> usize {
    foundation::text::utf8_len(lead)
}

/// Prompt classification, judged generatively and failing
/// closed on the unknown.
///
/// A `visible` prompt naming a secret would collect a
/// credential echoed on screen; a `secret` prompt naming the
/// account identity would mask the username the user is
/// trying to verify. Judging by a finite phrase list loses
/// to the next unlisted neighbour — plurals, prefix
/// compounds, credential words in another language/script,
/// homoglyph/leet spellings — so classification here is
/// inverted: every content word of a prompt must positively
/// classify as secret, identity, or benign/filler, and the
/// prompt kind must match that judgement. An unknown word
/// refuses both answer kinds (info/error prompts collect no
/// answer and stay unrestricted). Words classify by stem
/// (plural/derivational folding), by compound segmentation
/// (`codeword`, `benutzername`, `gebruikersnaam`), and over
/// normalised forms: compatibility decomposition of Latin,
/// compatibility folds (fullwidth, mathematical, circled,
/// parenthesised, squared, regional-indicator, small-caps),
/// combining marks attached to a word dropped without
/// splitting it, Cyrillic/Greek/Armenian confusable
/// skeleton, symbol/digit leet variants, and the original
/// script form (so a credential word in its own script
/// still judges). Every character is accounted for: a word
/// character, structural punctuation, a combining mark
/// attached to a word (dropped, rejoining it), or unknown
/// content — symbol/emoji/mask glyphs, format marks, and
/// standalone or preposed combining marks (a mark with no
/// word to splice is dropped content, however it is
/// spelled) judge unknown, never dropped invisibly behind
/// a benign word. A bare number is
/// neutral like filler, never benign by itself. Benign
/// neighbours ("Welcome", "Session:") positively classify
/// and stand; an obfuscated benign word that no longer
/// classifies refuses, which is the fail-closed direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PromptClass {
    Neutral = 0,
    Benign = 1,
    Identity = 2,
    Secret = 3,
}

#[rustfmt::skip]
const SECRET_WORDS: &[&str] = &[
    "password", "passphrase", "passcode", "passkey", "passwd", "pwd", "pass", "pin", "otp", "totp",
    "2fa", "mfa", "secret", "token", "credential", "authenticator", "verification", "auth",
    "authentication", "authorization", "authorisation", "factor", "answer", "question", "mnemonic",
    "seed", "code", "key", "phrase", "unlock", "recovery", "backup", "security", "private",
    "response", "challenge", "fingerprint", "biometric", "smartcard", "card", "phone",
    // Credential words in other languages (Latin script,
    // skeleton-folded spellings).
    "passwort", "kennwort", "contrasena", "clave", "wachtwoord", "senha", "chave", "passe",
    "parola", "chiave", "sifre", "haslo", "passord", "losenord", "salasana", "avain", "heslo",
    "jelszo", "adgangskode", "lozinka", "geslo", "sifra", "cle", "schlussel", "nyckel", "nokkel",
    "toegangscode", "zugangscode",
    // Credential words in their own script (original form).
    "пароль", "пароля", "парола", "лозинка", "шифра", "κωδικος", "κωδικός", "密码", "パスワード", "暗証番号",
    "비밀번호", "סיסמה", "رمز", "पासवर्ड", "รหัสผ่าน",
];

#[rustfmt::skip]
const IDENTITY_WORDS: &[&str] = &[
    "username", "userid", "user", "account", "name", "email", "mail", "identity", "identifier",
    "handle", "login", "logon", "signin", "surname", "nickname", "alias", "customer", "member",
    "address", "location",
    "guest", "root", "client", "employee", "operator", "admin", "administrator", "id",
    // Identity words in other languages (Latin script,
    // skeleton-folded spellings).
    "benutzer", "benutzername", "usuario", "nombre", "identifiant", "utilisateur", "gebruiker",
    "gebruikersnaam", "naam", "namn", "anvandare", "anvandarnamn", "kayttaja", "kayttajatunnus",
    "bruker", "brukernavn", "brugernavn", "notandi", "felhasznalo", "felhasznalonev", "uzytkownik",
    "uzivatel", "uporabnik", "korisnik", "kullanici", "adi", "utente", "utilizador", "brukare",
    // Identity words in their own script (original form).
    "логин", "логина", "пользователь", "користувач", "χρηστης", "ονομα", "ユーザー名", "사용자", "用户",
];

#[rustfmt::skip]
const BENIGN_WORDS: &[&str] = &[
    // Benign prompt nouns: session/context/choice words that
    // cannot solicit a credential or sensitive answer, so
    // they positively stand as visible prompts. Nouns naming
    // a credential-bearing or personal answer never belong
    // here: `card`/`phone` judge secret and `address`/
    // `location` judge identity (visible only bound to the
    // session username). `region`/`host`/`server`/`device`/
    // `network`/`domain` stand as login-context choices.
    "welcome", "session", "domain", "realm", "host", "server", "language", "keyboard", "layout",
    "desktop", "display", "device", "computer", "system", "network", "region",
    "screen", "type", "method", "mode", "option", "attempt",
];

/// Grammar/filler around a classified word ("enter your
/// password", "retype new password", "mot de passe").
/// Filler alone ("Enter:") names nothing and refuses both
/// answer kinds; it never makes a prompt benign by itself.
#[rustfmt::skip]
const FILLER_WORDS: &[&str] = &[
    "enter", "your", "you", "please", "input", "provide", "for", "of", "to", "the", "a", "an",
    "current", "new", "old", "retype", "repeat", "confirm", "again", "change", "expired",
    "expires", "soon", "must", "at", "least", "characters", "long", "one", "two", "three", "first",
    "second", "third", "step", "press", "insert", "touch", "with", "without", "using", "use",
    "via", "and", "or", "is", "are", "be", "will", "now", "then", "below", "above", "following",
    "required", "optional", "select", "choose", "try", "failed", "failure", "success", "error",
    "warning", "note", "information", "details", "continue", "cancel", "ok", "yes", "no", "s", "i",
    "de", "la", "le", "el", "der", "die", "das", "und", "et", "di", "da", "do", "in", "on", "as",
    "by", "from", "set", "create", "reset", "forgot", "verify", "check", "multi", "smart", "mot",
    "unix", "ldap", "kerberos", "radius", "sms", "sent", "send", "received", "text", "mobile",
    "hardware", "physical", "virtual", "local", "remote", "full", "last", "given", "family",
    "temporary", "initial", "default", "master", "primary", "personal",
];

/// Compound parts that carry no class alone but let a fused
/// compound segment (`codeword`, `keypair`, `surname`,
/// `accesscode`); the classified part decides the compound.
#[rustfmt::skip]
const NEUTRAL_PARTS: &[&str] = &[
    "word", "pair", "store", "base", "box", "sur", "nick", "smart", "finger", "print", "face",
    "voice", "api", "access", "anvandar", "toegang", "zugang", "mot",
];

/// Multi-word names whose parts alone do not classify
/// (`api key`, `log in`, `e-mail`, `one time`, and the
/// Arabic/Indonesian/Vietnamese credential names).
const SECRET_PHRASES: &[&[&str]] = &[
    &["api", "key"],
    &["access", "code"],
    &["access", "key"],
    &["one", "time"],
    &["kata", "sandi"],
    &["kata", "laluan"],
    &["mat", "khau"],
    &["كلمة", "المرور"],
    &["كلمة", "السر"],
    &["رمز", "عبور"],
];
const IDENTITY_PHRASES: &[&[&str]] = &[
    &["log", "in"],
    &["sign", "in"],
    &["e", "mail"],
    &["اسم", "المستخدم"],
    &["שם", "משתמש"],
];

/// Latin compatibility decomposition, by block: the base
/// letter each codepoint decomposes to (`.` = no Latin base;
/// the word then stays unclassified and refuses, rather than
/// guessing). Covers Latin-1 Supplement through Latin
/// Extended-B and Latin Extended Additional, so accented
/// kin (`pássword`, `passworḍ`, `paṣsword`, `ṗassword`)
/// fold by category, not by an enumerated homoglyph list.
const LATIN_BASE_C0: &str = concat!(
    "aaaaaa.ceeeeiiii.nooooo..uuuuy..aaaaaa.ceeeeiiii.nooooo..uuuuy.y",
    "aaaaaaccccccccdd..eeeeeeeeeegggggggghh..iiiiiiiii.iijjkk.llllll.",
    "...nnnnnn...oooooo..rrrrrrsssssssstttt..uuuuuuuuuuuuwwyyyzzzzzzs",
    "................................oo.............uu...............",
    "....dddlllnnnaaiioouuuuuuuuuu.aaaa....ggkkoooo..jdddgg..nnaa....",
    "aaaaeeeeiiiioooorrrruuuusstt..hh......aaeeooooooooyy............",
    "................",
);
const LATIN_BASE_1E00: &str = concat!(
    "aabbbbbbccddddddddddeeeeeeeeeeffgghhhhhhhhhhiiiikkkkkkllllllllmm",
    "mmmmnnnnnnnnoooooooopppprrrrrrrrssssssssssttttttttuuuuuuuuuuvvvv",
    "wwwwwwwwwwxxxxyyzzzzzzhtwy.s....aaaaaaaaaaaaaaaaaaaaaaaaeeeeeeee",
    "eeeeeeeeiiiioooooooooooooooooooooooouuuuuuuuuuuuuuyyyyyyyy......",
);

/// Fold one lowercased char into its skeleton form.
fn fold_skeleton_char(c: char, out: &mut String) {
    let cp = c as u32;
    let ascii_letter = |base: u32, idx: u32| char::from_u32(base + idx).unwrap_or(c);
    match cp {
        0x00..=0x7f => out.push(c),
        // Compatibility folds by block arithmetic: fullwidth,
        // mathematical alphanumeric (thirteen 52-letter
        // blocks) and digits, circled, parenthesised,
        // negative-circled, squared, negative-squared,
        // regional indicators, circled/parenthesised digits.
        0xff10..=0xff19 => out.push(ascii_letter('0' as u32, cp - 0xff10)),
        0xff21..=0xff3a => out.push(ascii_letter('a' as u32, cp - 0xff21)),
        0xff41..=0xff5a => out.push(ascii_letter('a' as u32, cp - 0xff41)),
        0x1d400..=0x1d6a3 => {
            let idx = (cp - 0x1d400) % 52;
            out.push(ascii_letter('a' as u32, idx % 26));
        }
        0x1d7ce..=0x1d7ff => out.push(ascii_letter('0' as u32, (cp - 0x1d7ce) % 10)),
        0x24b6..=0x24cf => out.push(ascii_letter('a' as u32, cp - 0x24b6)),
        0x24d0..=0x24e9 => out.push(ascii_letter('a' as u32, cp - 0x24d0)),
        0x249c..=0x24b5 => out.push(ascii_letter('a' as u32, cp - 0x249c)),
        0x1f150..=0x1f169 => out.push(ascii_letter('a' as u32, cp - 0x1f150)),
        0x1f130..=0x1f149 => out.push(ascii_letter('a' as u32, cp - 0x1f130)),
        0x1f170..=0x1f189 => out.push(ascii_letter('a' as u32, cp - 0x1f170)),
        0x1f1e6..=0x1f1ff => out.push(ascii_letter('a' as u32, cp - 0x1f1e6)),
        0x2460..=0x2468 => out.push(ascii_letter('1' as u32, cp - 0x2460)),
        0x2474..=0x247c => out.push(ascii_letter('1' as u32, cp - 0x2474)),
        0x2488..=0x2490 => out.push(ascii_letter('1' as u32, cp - 0x2488)),
        0x24ea => out.push('0'),
        // Ligatures and multi-letter decompositions.
        0xfb00 => out.push_str("ff"),
        0xfb01 => out.push_str("fi"),
        0xfb02 => out.push_str("fl"),
        0xfb03 => out.push_str("ffi"),
        0xfb04 => out.push_str("ffl"),
        0xfb05 | 0xfb06 => out.push_str("st"),
        0x0132 | 0x0133 => out.push_str("ij"),
        0x01c4..=0x01c6 | 0x01f1..=0x01f3 => out.push_str("dz"),
        0x01c7..=0x01c9 => out.push_str("lj"),
        0x01ca..=0x01cc => out.push_str("nj"),
        0x00df => out.push_str("ss"),
        0x00e6 => out.push_str("ae"),
        0x0153 => out.push_str("oe"),
        0x00fe => out.push_str("th"),
        // Latin letters decomposition leaves alone.
        0x0142 => out.push('l'),
        0x0111 | 0x00f0 => out.push('d'),
        0x00f8 => out.push('o'),
        0x0131 => out.push('i'),
        0x014b => out.push('n'),
        0x0127 => out.push('h'),
        0x0167 => out.push('t'),
        0x0192 => out.push('f'),
        0x0251 => out.push('a'),
        0x0254 => out.push('o'),
        0x0259 | 0x025b => out.push('e'),
        0x026a => out.push('i'),
        0x028a => out.push('u'),
        0x028c => out.push('v'),
        // Small capitals (phonetic extensions and kin).
        0x1d00 => out.push('a'),
        0x0299 => out.push('b'),
        0x1d04 => out.push('c'),
        0x1d05 => out.push('d'),
        0x1d07 => out.push('e'),
        0xa730 => out.push('f'),
        0x0262 => out.push('g'),
        0x029c => out.push('h'),
        0x1d0a => out.push('j'),
        0x1d0b => out.push('k'),
        0x029f => out.push('l'),
        0x1d0d => out.push('m'),
        0x0274 => out.push('n'),
        0x1d0f => out.push('o'),
        0x1d18 => out.push('p'),
        0xa7af => out.push('q'),
        0x0280 => out.push('r'),
        0xa731 => out.push('s'),
        0x1d1b => out.push('t'),
        0x1d1c => out.push('u'),
        0x1d20 => out.push('v'),
        0x1d21 => out.push('w'),
        0x028f => out.push('y'),
        0x1d22 => out.push('z'),
        // Cyrillic/Greek/Armenian confusable skeleton: the
        // Latin letter each imitates (incl. Komi de U+0501
        // as d, Armenian օ as o). The original-script form
        // is kept alongside, so native words still judge.
        0x0430 | 0x03b1 => out.push('a'),
        0x0432 | 0x03b2 => out.push('b'),
        0x0441 | 0x03c2 => out.push('c'),
        0x0434 | 0x03b4 => out.push('d'),
        0x0435 | 0x03b5 | 0x0454 => out.push('e'),
        0x0433 => out.push('r'),
        0x043d | 0x04bb | 0x03b7 => out.push('h'),
        0x0456 | 0x03b9 => out.push('i'),
        0x043a | 0x03ba => out.push('k'),
        0x043b | 0x03bb => out.push('n'),
        0x043c | 0x03bc => out.push('m'),
        0x043f | 0x03c0 | 0x0578 | 0x0576 => out.push('n'),
        0x043e | 0x03bf | 0x0585 | 0x03cc => out.push('o'),
        0x0440 | 0x03c1 => out.push('p'),
        0x0455 | 0x03c3 => out.push('s'),
        0x0442 | 0x03c4 | 0x057f => out.push('t'),
        0x0443 | 0x03c5 | 0x057d => out.push('u'),
        0x03bd | 0x057e => out.push('v'),
        0x0448 | 0x03c9 => out.push('w'),
        0x0445 | 0x03c7 => out.push('x'),
        0x044f => out.push('r'),
        0x0501 => out.push('d'),
        0x0586 => out.push('f'),
        0x0565 => out.push('e'),
        0x0571 => out.push('j'),
        0x0580 => out.push('r'),
        0x0570 => out.push('h'),
        // Latin decomposition by block table.
        0x00c0..=0x024f => match LATIN_BASE_C0.as_bytes().get((cp - 0x00c0) as usize) {
            Some(b) if *b != b'.' => out.push((*b as char).to_ascii_lowercase()),
            _ => out.push(c),
        },
        0x1e00..=0x1eff => match LATIN_BASE_1E00.as_bytes().get((cp - 0x1e00) as usize) {
            Some(b) if *b != b'.' => out.push(*b as char),
            _ => out.push(c),
        },
        _ => out.push(c),
    }
}

/// Original-script form of one char: Greek tonos/dialytika
/// stripped to the base letter, everything else as written.
fn fold_original_char(c: char) -> char {
    match c {
        'ά' => 'α',
        'έ' => 'ε',
        'ή' => 'η',
        'ί' | 'ϊ' | 'ΐ' => 'ι',
        'ό' => 'ο',
        'ύ' | 'ϋ' | 'ΰ' => 'υ',
        'ώ' => 'ω',
        _ => c,
    }
}

/// One prompt word in every form it may judge under:
/// original script, confusable/decomposition skeleton, and
/// digit-leet variants of the skeleton (`p4ssword`,
/// `log-1n` -> `in`, `l0gin`).
struct PromptWord {
    forms: Vec<String>,
}

fn leet_variants(skeleton: &str) -> Vec<String> {
    let alts = |c: char| -> Option<&'static [char]> {
        Some(match c {
            '0' => &['o'],
            '1' => &['l', 'i'],
            '2' => &['z'],
            '3' => &['e'],
            '4' => &['a'],
            '5' => &['s'],
            '6' => &['g', 'b'],
            '7' => &['t'],
            '8' => &['b'],
            '9' => &['g', 'q'],
            _ => return None,
        })
    };
    let chars: Vec<char> = skeleton.chars().collect();
    let positions: Vec<usize> = chars
        .iter()
        .enumerate()
        .filter(|(_, c)| alts(**c).is_some())
        .map(|(i, _)| i)
        .collect();
    if positions.is_empty() {
        return Vec::new();
    }
    // Canonical substitution plus single-position flips:
    // bounded however many leet digits a hostile word packs.
    let mut variants = Vec::new();
    let canonical: Vec<char> = chars
        .iter()
        .map(|c| alts(*c).map(|a| a[0]).unwrap_or(*c))
        .collect();
    variants.push(canonical.iter().collect::<String>());
    for &pos in &positions {
        for &alt in alts(chars[pos]).unwrap_or(&[]) {
            if alt == canonical[pos] {
                continue;
            }
            let mut v = canonical.clone();
            v[pos] = alt;
            variants.push(v.iter().collect());
            if variants.len() >= 16 {
                return variants;
            }
        }
    }
    // Two-position flips for short words (`1n` -> `in` is a
    // single flip; `l0g1n` needs both 0 and 1 resolved,
    // which the canonical+flip set covers only if one of
    // them is canonical — enumerate fully when small).
    if positions.len() <= 4 {
        let mut combos: Vec<Vec<char>> = vec![chars.clone()];
        for &pos in &positions {
            let mut next = Vec::new();
            for combo in &combos {
                for &alt in alts(chars[pos]).unwrap_or(&[]) {
                    let mut v = combo.clone();
                    v[pos] = alt;
                    next.push(v);
                }
            }
            combos = next;
        }
        for combo in combos {
            let s: String = combo.iter().collect();
            if !variants.contains(&s) {
                variants.push(s);
            }
        }
    }
    variants
}

/// Weight of one mask/blank glyph: a dot-, underscore-, or
/// dash-class mark in any spelling that structural
/// punctuation admits — ASCII, the dash block, dot leaders
/// and ellipsis (weighted by the dots they spell: one-dot
/// leader 1, two-dot leader 2, ellipsis 3), hyphenation
/// point, CJK full stop and ditto mark, wave and wavy
/// dashes, the
/// small/fullwidth/halfwidth forms of full stop, hyphen,
/// and low line, and the Devanagari danda sentence
/// terminator (double danda weighs two). A standalone
/// Hebrew maqaf is a dash spelling here (between letters
/// it splices instead; see [`prompt_words`]). The soft
/// hyphen is not a dash spelling: it is format content,
/// judged by category before any whitespace or dash
/// branch, like every format-spoof spelling.
/// Dot/dash glyphs outside structural
/// punctuation (bullets, middle dots, double low line,
/// small em dash, vertical/diagonal ellipses, overlines,
/// two-/three-em dashes, ...) never reach this judgement:
/// they are unknown content outright, the stricter verdict.
fn mask_glyph_weight(c: char) -> Option<usize> {
    Some(match c {
        '.' | '_' | '-' | '\u{05be}' => 1,
        // Hyphen, non-breaking hyphen, figure dash, en dash,
        // em dash, horizontal bar.
        '\u{2010}'..='\u{2015}' => 1,
        '\u{2024}' | '\u{2027}' => 1,
        '\u{2025}' => 2,
        '\u{2026}' => 3,
        // Ideographic full stop, ditto mark, wave dash,
        // wavy dash.
        '\u{3002}' | '\u{3003}' | '\u{301c}' | '\u{3030}' => 1,
        // Small full stop, small hyphen-minus.
        '\u{fe52}' | '\u{fe63}' => 1,
        // Fullwidth hyphen-minus, fullwidth full stop,
        // fullwidth low line, halfwidth ideographic full stop.
        '\u{ff0d}' | '\u{ff0e}' | '\u{ff3f}' | '\u{ff61}' => 1,
        // Devanagari danda, double danda.
        '\u{0964}' => 1,
        '\u{0965}' => 2,
        _ => return None,
    })
}

/// Separator class of one structural punctuation glyph
/// outside the dot/dash/underscore mask classes: the
/// category a repeated or empty cluster is judged by, in
/// every spelling structural punctuation admits (ASCII,
/// small, fullwidth/halfwidth, ideographic, Arabic,
/// Armenian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SeparatorClass {
    Comma,
    Colon,
    Semicolon,
    Question,
    Exclamation,
    Solidus,
    ArmenianMark,
}

fn separator_class(c: char) -> Option<SeparatorClass> {
    use SeparatorClass::*;
    Some(match c {
        ',' | '\u{055d}' | '\u{060c}' | '\u{3001}' | '\u{fe50}' | '\u{fe51}' | '\u{ff0c}'
        | '\u{ff64}' => Comma,
        ':' | '\u{05c3}' | '\u{fe55}' | '\u{ff1a}' => Colon,
        ';' | '\u{061b}' | '\u{fe54}' | '\u{ff1b}' => Semicolon,
        '?' | '\u{00bf}' | '\u{055e}' | '\u{061f}' | '\u{fe56}' | '\u{ff1f}' => Question,
        '!' | '\u{00a1}' | '\u{055c}' | '\u{fe57}' | '\u{ff01}' => Exclamation,
        '/' | '\\' | '\u{05c0}' | '\u{2044}' | '\u{fe68}' | '\u{ff0f}' | '\u{ff3c}' => Solidus,
        '\u{055b}' | '\u{055f}' => ArmenianMark,
        _ => return None,
    })
}

/// Directional quote/bracket glyph: its pair identity and
/// whether it opens. Spellings of one pair (ASCII,
/// fullwidth, small) share an identity, so an empty pair
/// judges the same however it is spelled; distinct pairs
/// nest (`([session])`, angle inside curly quotes).
fn pair_glyph(c: char) -> Option<(u8, bool)> {
    Some(match c {
        '(' | '\u{fe59}' | '\u{ff08}' => (1, true),
        ')' | '\u{fe5a}' | '\u{ff09}' => (1, false),
        '[' | '\u{ff3b}' => (2, true),
        ']' | '\u{ff3d}' => (2, false),
        '{' | '\u{fe5b}' | '\u{ff5b}' => (3, true),
        '}' | '\u{fe5c}' | '\u{ff5d}' => (3, false),
        '\u{3008}' => (4, true),
        '\u{3009}' => (4, false),
        '\u{300a}' => (5, true),
        '\u{300b}' => (5, false),
        '\u{300c}' => (6, true),
        '\u{300d}' => (6, false),
        '\u{300e}' => (7, true),
        '\u{300f}' => (7, false),
        '\u{3010}' => (8, true),
        '\u{3011}' => (8, false),
        '\u{3014}' => (9, true),
        '\u{3015}' => (9, false),
        '\u{3016}' => (10, true),
        '\u{3017}' => (10, false),
        '\u{3018}' => (11, true),
        '\u{3019}' => (11, false),
        '\u{301a}' => (12, true),
        '\u{301b}' => (12, false),
        '\u{301d}' => (13, true),
        '\u{301e}' | '\u{301f}' => (13, false),
        '\u{00ab}' => (14, true),
        '\u{00bb}' => (14, false),
        '\u{2039}' => (15, true),
        '\u{203a}' => (15, false),
        '\u{2018}' | '\u{201a}' | '\u{201b}' => (16, true),
        '\u{2019}' => (16, false),
        '\u{201c}' | '\u{201e}' | '\u{201f}' => (17, true),
        '\u{201d}' => (17, false),
        '\u{2045}' => (18, true),
        '\u{2046}' => (18, false),
        '\u{ff5f}' => (19, true),
        '\u{ff60}' => (19, false),
        _ => return None,
    })
}

/// Symmetric quote glyph (same mark opens and closes):
/// single-quote spellings judge as one pair, double-quote
/// spellings as another, so an empty pair refuses while
/// quoted words (`'welcome' 'session'`) stand.
fn symmetric_quote(c: char) -> Option<usize> {
    match c {
        '\'' | '\u{055a}' | '\u{ff07}' => Some(0),
        '"' | '\u{ff02}' => Some(1),
        _ => None,
    }
}

/// Judgement of one combining mark by the category it
/// spells, total over every Latin/Greek/Cyrillic combining
/// block the splice ranges admit (0300-036F, 0483-0489,
/// 1AB0-1AFF, 1DC0-1DFF, 20D0-20F0, 302A-302F,
/// FE20-FE2F): no codepoint in those blocks falls through
/// to a silent diacritic splice, and an unassigned or
/// future codepoint in them judges symbol content until
/// it is classified a genuine diacritic, so the next kin
/// spelling cannot vanish glued the way an enumerated
/// mask/symbol list let it. Script vowel/cantillation
/// marks outside those blocks are genuine diacritics;
/// musical combining marks are symbol content.
///
/// - `Diacritic`: a genuine accent/tone/hook/ring/cedilla/
///   ogonek/comma/horn/candrabindu, Greek and Cyrillic
///   breathings, ideographic tone marks, and combining
///   letters/abbreviations. Attached to a word it is
///   dropped without splitting, rejoining the word, under
///   the three-mark stack bound in [`prompt_words`].
/// - `Mask(weight)`: a line/dot/dash-class mark — macron,
///   overline, dot above/below in every position spelling,
///   diaeresis below, low line, minus below, vertical line
///   above/below, vertical tilde, not-tilde/homothetic and
///   equals/almost-equal relation spellings, wiggly/snake/
///   zigzag lines in either position, centralization
///   strokes, titlo/pokrytie, suspension mark, macron- and
///   accent-compound spellings, double breve/tilde/arch
///   tie spellings, the hangul dot tone marks, and every
///   half/conjoining mark (FE20-FE2F: ligature, double
///   tilde, macron, tilde-below, and titlo halves alike,
///   each half weighing one so a spelled-out pair weighs
///   two). Glued to a word it spells the same blank as
///   its spacing twin, so it joins the mask cluster by
///   weight; a single weight-one mark stands as one
///   structural mark, and the double-line spellings weigh
///   two, like the double danda.
/// - `Symbol`: a mark spelling symbol content onto its
///   base — the whole combining-for-symbols block outside
///   its arrow spellings (enclosing circle/square/diamond/
///   circle-backslash/screen/keycap/triangle, ring and
///   solidus/stroke/tilde/parenthesis overlays, three/four
///   dots, triple underdot, wide bridge, annuity,
///   asterisk), brackets/parentheses/open marks/angles in
///   every block spelling, bridge spellings, plus/number/
///   infinity/square/x/deletion marks, double ring below,
///   Cyrillic enclosing signs, and musical marks. Glued
///   or standalone it refuses both answer kinds, like the
///   symbol glyph it spells.
/// - `Arrow`: an arrow/harpoon/arrowhead spelling above
///   or below the base, in any block. Between letters it
///   is a diacritic splice rejoining the word it modifies
///   (`p\u{20d0}assword` still judges secret); trailing a
///   word, repeated, or standalone it is dangling symbol
///   content and refuses, so it cannot collect echoed
///   behind a benign word or pass secret behind a secret
///   word. Overlay arrow spellings are `Symbol`, not this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CombiningJudgement {
    Diacritic,
    Mask(usize),
    Symbol,
    Arrow,
}

fn combining_judgement(c: char) -> CombiningJudgement {
    use CombiningJudgement::*;
    match c {
        // Genuine diacritics, by subrange of each block:
        // accents, breve/caron/circumflex/tilde, diaeresis
        // above, hook, ring above, double acute/grave,
        // candrabindu, inverted breve, comma spellings,
        // tacks, horn, half rings, palatalized/retroflex
        // hooks, ring below, comma below, cedilla, ogonek,
        // caron/circumflex/breve below, tilde below,
        // seagull below, Greek tone/breathing/subscript,
        // fermata, and combining letters.
        '\u{0300}'..='\u{0303}'
        | '\u{0306}'
        | '\u{0308}'..='\u{030c}'
        | '\u{030f}'..='\u{0319}'
        | '\u{031b}'..='\u{031e}'
        | '\u{0321}'..='\u{0322}'
        | '\u{0325}'..='\u{0328}'
        | '\u{032c}'..='\u{0330}'
        | '\u{033c}'
        | '\u{0340}'..='\u{0345}'
        | '\u{0351}'..='\u{0352}'
        | '\u{0357}'
        | '\u{0363}'..='\u{036f}'
        // Cyrillic palatalization and breathings.
        | '\u{0484}'..='\u{0486}'
        // Doubled circumflex, diaeresis-ring, combining
        // w letters, triple acute, insular letters.
        | '\u{1ab0}'..='\u{1ab1}'
        | '\u{1abf}'..='\u{1ac0}'
        | '\u{1acb}'..='\u{1ace}'
        // Dotted grave/acute, r below, ogonek above, and
        // the combining-letter/abbreviation run.
        | '\u{1dc0}'..='\u{1dc1}'
        | '\u{1dca}'
        | '\u{1dce}'
        | '\u{1dd0}'..='\u{1df7}'
        // Ideographic tone marks.
        | '\u{302a}'..='\u{302d}' => Diacritic,
        // Mask weight one: line/dot/tie spellings and
        // every half mark, as documented above.
        '\u{0304}'
        | '\u{0305}'
        | '\u{0307}'
        | '\u{030d}'
        | '\u{0320}'
        | '\u{0323}'..='\u{0324}'
        | '\u{0329}'
        | '\u{032b}'
        | '\u{0331}'..='\u{0332}'
        | '\u{033e}'
        | '\u{034a}'..='\u{034b}'
        | '\u{0358}'
        | '\u{035b}'..='\u{035d}'
        | '\u{0360}'..='\u{0361}'
        | '\u{0483}'
        | '\u{0487}'
        | '\u{1ab6}'
        | '\u{1ab9}'..='\u{1aba}'
        | '\u{1dc2}'..='\u{1dc9}'
        | '\u{1dcb}'..='\u{1dcd}'
        | '\u{1dcf}'
        | '\u{1df8}'
        | '\u{1dfa}'
        | '\u{1dfc}'
        | '\u{302e}'
        | '\u{fe20}'..='\u{fe2f}' => Mask(1),
        // Mask weight two: the double-line spellings.
        '\u{030e}'
        | '\u{0333}'
        | '\u{033f}'
        | '\u{0347}'..='\u{0348}'
        | '\u{034c}'
        | '\u{035e}'..='\u{035f}'
        | '\u{1dfd}'
        | '\u{302f}' => Mask(2),
        // Arrow/harpoon/arrowhead spellings above or
        // below the base, in every block.
        '\u{034d}'..='\u{034e}'
        | '\u{0350}'
        | '\u{0354}'..='\u{0356}'
        | '\u{0362}'
        | '\u{1ab3}'
        | '\u{1dfe}'..='\u{1dff}'
        | '\u{20d0}'..='\u{20d1}'
        | '\u{20d4}'..='\u{20d7}'
        | '\u{20e1}'
        | '\u{20ec}'..='\u{20ef}' => Arrow,
        // Symbol content in the admitted blocks, and
        // musical combining marks.
        '\u{031a}'
        | '\u{031f}'
        | '\u{032a}'
        | '\u{0334}'..='\u{0338}'
        | '\u{033a}'..='\u{033b}'
        | '\u{033d}'
        | '\u{0346}'
        | '\u{0349}'
        | '\u{0353}'
        | '\u{0359}'..='\u{035a}'
        | '\u{0488}'..='\u{0489}'
        | '\u{1ab2}'
        | '\u{1ab4}'..='\u{1ab5}'
        | '\u{1ab7}'..='\u{1ab8}'
        | '\u{1abb}'..='\u{1abe}'
        | '\u{1ac1}'..='\u{1aca}'
        | '\u{1df9}'
        | '\u{1dfb}'
        | '\u{20d2}'..='\u{20d3}'
        | '\u{20d8}'..='\u{20e0}'
        | '\u{20e2}'..='\u{20eb}'
        | '\u{20f0}'
        | '\u{1d165}'..='\u{1d169}'
        | '\u{1d16d}'..='\u{1d172}'
        | '\u{1d17b}'..='\u{1d182}'
        | '\u{1d185}'..='\u{1d18b}'
        | '\u{1d1aa}'..='\u{1d1ad}'
        | '\u{1d242}'..='\u{1d244}' => Symbol,
        // Total over the admitted combining blocks: an
        // unassigned or future codepoint there is symbol
        // content until classified, never a silent splice.
        // Outside them, script marks are diacritics.
        _ if matches!(
            c,
            '\u{0300}'..='\u{036f}'
                | '\u{0483}'..='\u{0489}'
                | '\u{1ab0}'..='\u{1aff}'
                | '\u{1dc0}'..='\u{1dff}'
                | '\u{20d0}'..='\u{20f0}'
                | '\u{302a}'..='\u{302f}'
                | '\u{fe20}'..='\u{fe2f}'
        ) =>
        {
            Symbol
        }
        _ => Diacritic,
    }
}

/// Structural punctuation admitted as a separator: sentence
/// marks, quotes, brackets, dashes, slashes, underscore, in
/// every spelling (ASCII, small, fullwidth/halfwidth,
/// ideographic, Arabic, Armenian). Every admitted glyph is
/// accounted by one of the cluster judgements in
/// [`prompt_words`] — mask weight, separator class, pair
/// glyph, or symmetric quote — and the remy_2589 sweep pins
/// that doubling any admitted glyph behind a benign word
/// refuses both answer kinds, so a future range admission
/// cannot re-open an unaccounted glyph. Mask glyphs (`*`,
/// bullets), `#`/`%`/`&`, and operator/currency symbols are
/// not separators.
fn structural_separator(c: char) -> bool {
    matches!(
        c,
        '.' | ',' | ':' | ';' | '?' | '!' | '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}'
            | '-' | '/' | '\\' | '_' | '\u{00a1}' | '\u{00ab}' | '\u{00bb}' | '\u{00bf}'
            | '\u{055a}'..='\u{055f}' | '\u{05c0}' | '\u{05c3}' | '\u{060c}' | '\u{061b}'
            | '\u{061f}' | '\u{0964}' | '\u{0965}' | '\u{2010}'..='\u{2015}'
            | '\u{2018}'..='\u{201f}' | '\u{2024}'..='\u{2027}' | '\u{2039}' | '\u{203a}'
            | '\u{2044}'..='\u{2046}' | '\u{3001}'..='\u{3003}' | '\u{3008}'..='\u{3011}'
            | '\u{3014}'..='\u{301f}' | '\u{3030}' | '\u{fe50}'..='\u{fe52}'
            | '\u{fe54}'..='\u{fe57}' | '\u{fe59}' | '\u{fe5a}' | '\u{fe5b}' | '\u{fe5c}'
            | '\u{fe63}' | '\u{fe68}' | '\u{ff01}' | '\u{ff02}' | '\u{ff07}'..='\u{ff09}'
            | '\u{ff0c}'..='\u{ff0f}' | '\u{ff1a}' | '\u{ff1b}' | '\u{ff1f}'
            | '\u{ff3b}'..='\u{ff3d}' | '\u{ff3f}' | '\u{ff5b}' | '\u{ff5d}' | '\u{ff5f}'
            | '\u{ff60}' | '\u{ff61}' | '\u{ff64}'
    )
}

/// Split prompt text into words, accounting for every
/// character. Format and control content judges first, by
/// category, before any whitespace, dash, or word branch:
/// every format-spoof spelling (non-breaking and other
/// White_Space spellings outside space/tab/LF, line and
/// paragraph separators, soft hyphen, zero-width/bidi/
/// variation/tag marks, blank fillers) and every control
/// spelling outside tab/LF (vertical tab, form feed,
/// carriage return, next-line, ...) is unknown content on
/// every path, so the constructed `on_response` sink and
/// the wire sink agree on both answer kinds; only space,
/// tab, and LF separate as whitespace. Structural
/// punctuation (sentence marks, quotes, brackets, dashes,
/// slashes) separates. A diacritic combining mark attached
/// to a word is dropped *without* splitting, so a spliced
/// word (`welco\u{301}me`, an arrow/harpoon spelling
/// between letters, a word-final acute) rejoins before
/// judgement; a mask-class combining mark glued to a word
/// joins the mask cluster by weight and a symbol combining
/// mark is symbol content (see [`combining_judgement`],
/// total over the admitted combining blocks), so neither
/// vanishes glued where its spacing spelling would
/// refuse, and an arrow/harpoon spelling trailing a word
/// is dangling symbol content. A combining mark with no
/// word attached — standalone behind a benign word or
/// preposed before one — is unknown content, because a
/// mark with nothing to splice is dropped content spelled
/// in combining form (combining low line/overline/dot and
/// Hebrew maqaf blanks included). Symbol leet
/// (`p@ssword`, `$ecret`) folds to the letter it imitates
/// when a letter/digit follows it. Anything else — emoji,
/// dingbats, mask/bullet glyphs, currency/math/technical
/// symbols, private-use or unassigned codepoints — is
/// semantic content this classifier cannot read, so it
/// marks the prompt unknown (refusing both answer kinds)
/// instead of vanishing behind a benign word
/// (`Welcome <key emoji>:`). Mask/blank content is judged
/// by category, not glyph shape: dot/underscore/dash-class
/// glyphs (see [`mask_glyph_weight`]) accumulate across
/// one punctuation cluster — spaced, mixed, or interspersed
/// with other structural marks — until the next word
/// character, and a cluster weighing more than a single
/// structural mark is unknown (`Welcome ..:`,
/// `Welcome - -:`, `Welcome .-_:`, `Welcome <ellipsis>:`
/// all refuse), while a single mark stays structural
/// (`Welcome. Session:`, a hyphenated benign word,
/// `6-8 characters`). The same cluster judgement covers
/// the other separator classes (see [`separator_class`]):
/// a separator class repeated in a cluster — spaced or
/// in mixed spellings, or interspersed with other
/// marks — is a blank field spelled with
/// separator glyphs (`Welcome ,,:`, `Welcome ::`,
/// `Password //:` refuse), and an empty quote/bracket pair
/// (`Welcome ():`, `Password "":`, angle/curly/CJK pairs
/// included) is a blank field spelled as a pair. The
/// cluster total accumulates across every category
/// structural punctuation admits — separator, mask,
/// opening-quote, pair, and closing-quote glyphs in one
/// cluster past the structural bound of the fullest
/// legitimate cluster (`Welcome?!:`, quoted or not) is
/// the same blank spelled as a separator salad, whether
/// the glyphs repeat a class or tour the classes
/// (`Welcome ,;?!/:` and `Welcome ,;?):` refuse: an
/// unmatched pair glyph is unpaired blank content, never
/// free, and closers joined in one cluster by a separator
/// salad cannot tour for free either). The one allowance
/// is a single matched completion per cluster — the first
/// closing glyph that completes a pair or quote opened
/// before the word — which the fullest legitimate
/// clusters need (`"Welcome?!":`, `Welcome ([{session}]):`)
/// and which a salad cannot spend twice. Single marks,
/// mixed structural clusters within the bound, and
/// bracketed or quoted words (`Welcome (session):`,
/// `Session [1]:`, nested distinct pairs) stay structural.
/// Combining marks glued to one base letter judge by
/// stack as well as category: a diacritic spelling stacks
/// at most three marks on a letter (Vietnamese
/// circumflex-acute-dot, Greek breathing-accent-subscript,
/// Hebrew vowel-dagesh-cantillation), so a fourth stacked
/// mark — repeated, mixed, or combining letters spelling
/// content onto the base — is blank content past a
/// diacritic spelling, not a splice. Symmetric quotes judge by
/// attachment and context, not toggle parity alone: an
/// apostrophe attached to a word is a possessive or
/// contraction, never a quote opening that could shield an
/// empty pair behind it (`Welcome session's '':` refuses,
/// `Welcome users':` stands). A possessive apostrophe
/// counts as a quote completed in its cluster, in every
/// single-quote spelling and across quote kinds, so a
/// further quote opening in that same cluster — the
/// second half of a glued empty pair (`session''`,
/// `users''`, mixed spellings), a spaced stray
/// (`session' '`), or a stray after a just-closed quote —
/// must close over a word or it is an empty pair spelled
/// around the possessive parity, while a quoted word
/// after a possessive (`users' 'session'`) stands. A quote
/// reopened in the cluster that just completed one and
/// never closed again is likewise an empty pair spelled
/// around the toggle (`Welcome "session "":` refuses),
/// while quoted words stand. Dangling glyphs judge across
/// kinds and categories, not per kind: two quote/pair
/// glyphs in one cluster that complete nothing — a
/// cross-kind empty pair (`session"'`, spaced or in any
/// spelling), a possessive or curly quote beside a
/// dangling glyph of another category (`session'\u{2019}`,
/// `session('`, `session')`), or a dangling glyph beside
/// a quote/pair completed in that same cluster
/// (`"session" (`, `(session) '`) — are the empty pair
/// spelled across kinds/categories and refuse, where one
/// stray glyph, matched or nested pairs, quoted words,
/// and a quoted or bracketed word after a possessive
/// stand.
/// The second return value is that unknown-content flag.
fn prompt_words(lower: &str) -> (Vec<PromptWord>, bool) {
    let chars: Vec<char> = lower.to_lowercase().chars().collect();
    let mut words = Vec::new();
    let mut unknown_content = false;
    // Mask/blank weight accumulated in the current
    // punctuation cluster; reset by the next word character.
    let mut mask_cluster_weight = 0usize;
    // Separator classes and directional pair glyphs in
    // the current cluster, likewise reset by a word
    // character (whitespace and other marks do not reset).
    let mut separator_cluster: Vec<SeparatorClass> = Vec::new();
    let mut pair_cluster_glyphs: Vec<(u8, bool)> = Vec::new();
    // Open directional pairs: (pair identity, word-character
    // count when it opened). The count doubles as the
    // cluster identity — it changes only at a word
    // character, which ends a cluster — and a pair closing
    // at the count it opened at held no word: an empty pair.
    let mut pair_stack: Vec<(u8, usize)> = Vec::new();
    // Clusters holding a quote/pair glyph that matched
    // nothing — an unmatched pair closer here, unclosed
    // pair/symmetric-quote openers added at the end — and
    // clusters where a quote/pair completed (a matched
    // closer, or a possessive apostrophe). Two dangling
    // glyphs in one cluster, or one dangling glyph in a
    // cluster that also completed one, are an empty pair
    // spelled across kinds/categories, whatever spellings
    // the glyphs use; one stray mark stands.
    let mut dangling_clusters: Vec<usize> = Vec::new();
    let mut completed_clusters: Vec<usize> = Vec::new();
    // Open symmetric quotes, by the word-character count at
    // which each opened; closing at the same count is an
    // empty pair.
    let mut symmetric_quotes: [Option<usize>; 2] = [None, None];
    // Separator, mask, quote, and pair glyphs accumulated
    // in the current cluster, across every category; past
    // the structural bound (the fullest legitimate cluster,
    // `?!:`) the cluster is a separator salad. Reset by the
    // next word character, like the other cluster state.
    let mut cluster_total = 0usize;
    // The single matched-completion allowance for the
    // current cluster: the first closing glyph completing
    // a pair or quote opened before the word is free (the
    // fullest legitimate clusters, `"Welcome?!":` and
    // `([{session}]):`, need exactly that one); every
    // further closer counts like any other glyph.
    let mut cluster_completion_credit = true;
    // Combining marks stacked on the current base letter;
    // past a diacritic spelling (three) the stack is blank
    // content. Reset by the next word character and by any
    // separator or boundary glyph.
    let mut combining_run = 0usize;
    let mut word_chars = 0usize;
    let mut original = String::new();
    let mut skeleton = String::new();
    let flush = |original: &mut String, skeleton: &mut String, words: &mut Vec<PromptWord>| {
        if original.is_empty() {
            return;
        }
        let mut forms = vec![std::mem::take(original)];
        let skel = std::mem::take(skeleton);
        if !forms.contains(&skel) {
            forms.push(skel.clone());
        }
        for variant in leet_variants(&skel) {
            if !forms.contains(&variant) {
                forms.push(variant);
            }
        }
        words.push(PromptWord { forms });
    };
    for (i, &c) in chars.iter().enumerate() {
        let cp = c as u32;
        let next_alnum = chars.get(i + 1).is_some_and(|n| n.is_alphanumeric());
        let symbol_leet = match c {
            '@' => Some('a'),
            '$' => Some('s'),
            '€' => Some('e'),
            '+' => Some('t'),
            '!' | '|' => Some('i'),
            '£' => Some('l'),
            '¥' => Some('y'),
            _ => None,
        };
        // Compatibility letters (circled, parenthesised,
        // squared, regional-indicator, ...) are symbol
        // category, not alphanumeric; they are word
        // characters here or their fold never runs.
        let foldable = matches!(
            cp,
            0xff10..=0xff19
                | 0xff21..=0xff3a
                | 0xff41..=0xff5a
                | 0x1d400..=0x1d6a3
                | 0x1d7ce..=0x1d7ff
                | 0x2460..=0x24e9
                | 0x1f130..=0x1f189
                | 0x1f1e6..=0x1f1ff
                | 0xfb00..=0xfb06
                | 0x1d00..=0x1d2b
                | 0x0299
                | 0x0262
                | 0x029c
                | 0x029f
                | 0x0274
                | 0x0280
                | 0x028f
                | 0xa730
                | 0xa731
                | 0xa7af
        );
        // Only space/tab/LF separate as whitespace; every
        // other White_Space spelling is format/control
        // content judged first below.
        let separator = matches!(c, ' ' | '\t' | '\n') || structural_separator(c);
        // Combining marks splice a word they are attached
        // to; format characters never splice (below). A mark
        // range not listed falls to unknown below — the
        // fail-closed direction, never a silent drop.
        let splice_mark = matches!(
            cp,
            0x0300..=0x036f
                | 0x0483..=0x0489
                | 0x0591..=0x05c7
                | 0x0610..=0x061a
                | 0x064b..=0x065f
                | 0x0670
                | 0x06d6..=0x06ed
                | 0x0711
                | 0x0730..=0x074a
                | 0x07a6..=0x07b0
                | 0x07eb..=0x07f3
                | 0x0816..=0x082d
                | 0x0859..=0x085b
                | 0x08d3..=0x08ff
                | 0x17b4..=0x17b5
                | 0x180b..=0x180f
                | 0x1ab0..=0x1aff
                | 0x1dc0..=0x1dff
                | 0x200b..=0x200f
                | 0x202a..=0x202e
                | 0x2060..=0x2064
                | 0x2066..=0x206f
                | 0x20d0..=0x20f0
                | 0x302a..=0x302f
                | 0x3099..=0x309a
                | 0xfe00..=0xfe0f
                | 0xfe20..=0xfe2f
                | 0xfeff
                | 0xfff9..=0xfffb
                | 0x1bca0..=0x1bca3
                | 0x1d165..=0x1d169
                | 0x1d16d..=0x1d172
                | 0x1d173..=0x1d17a
                | 0x1d17b..=0x1d182
                | 0x1d185..=0x1d18b
                | 0x1d1aa..=0x1d1ad
                | 0x1d242..=0x1d244
                | 0xe0001
                | 0xe0020..=0xe007f
                | 0xe0100..=0xe01ef
        );
        // A Hebrew maqaf between letters splices the word
        // it hyphenates; standing alone it is a dash
        // spelling and joins the mask cluster below.
        // `original` non-empty is exactly "attached to the
        // word in progress": every separator, whitespace
        // included, flushes it.
        let dash_splice = c == '\u{05be}' && !original.is_empty() && next_alnum;
        if crate::is_format_spoof(c) || (c.is_control() && !matches!(c, '\t' | '\n')) {
            // Format/control content by category, before
            // any whitespace, dash, word, or splice branch:
            // non-breaking and other White_Space spellings,
            // line/paragraph separators, soft hyphen,
            // zero-width/bidi/variation/tag marks, blank
            // fillers, and control whitespace (vertical tab,
            // form feed, carriage return, next-line) refuse
            // both answer kinds on the constructed path
            // exactly as the wire peer-text judgement refuses
            // them, single or doubled, between words or
            // trailing. Space/tab/LF never reach here.
            unknown_content = true;
            combining_run = 0;
            flush(&mut original, &mut skeleton, &mut words);
        } else if dash_splice {
            // Dropped without splitting, like a splice mark.
        } else if let Some(weight) = mask_glyph_weight(c) {
            // One structural mark stands; a cluster weighing
            // more — short, spaced, mixed, or a multi-dot
            // glyph in any spelling — is blank/mask content.
            // Whitespace and other structural marks between
            // mask glyphs do not reset the cluster; only the
            // next word character does.
            mask_cluster_weight += weight;
            cluster_total += weight;
            combining_run = 0;
            if mask_cluster_weight > 1 {
                unknown_content = true;
            }
            flush(&mut original, &mut skeleton, &mut words);
        } else if let Some(letter) = symbol_leet.filter(|_| next_alnum) {
            mask_cluster_weight = 0;
            cluster_total = 0;
            cluster_completion_credit = true;
            combining_run = 0;
            separator_cluster.clear();
            pair_cluster_glyphs.clear();
            word_chars += 1;
            original.push(c);
            skeleton.push(letter);
        } else if separator {
            // Repeated/empty separator clusters judge by
            // category: one structural mark of a class
            // stands, a class repeated in the cluster
            // (spaced or in mixed spellings) is blank
            // content, as is an empty quote/bracket pair.
            // Distinct classes within the structural bound
            // (`Welcome?!:`) stay structural; the cluster
            // total below refuses a salad past it, however
            // the glyphs are distributed across classes,
            // pair and closing-quote glyphs included.
            combining_run = 0;
            if let Some(class) = separator_class(c) {
                cluster_total += 1;
                if separator_cluster.contains(&class) {
                    unknown_content = true;
                } else {
                    separator_cluster.push(class);
                }
            } else if let Some(quote) = symmetric_quote(c) {
                // An apostrophe attached to a word is a
                // possessive or contraction, not a quote
                // opening: between letters it never toggles,
                // and word-finally with no quote open it is
                // a possessive (`users'`). Word-finally with
                // a quote open it closes that quote
                // (`'welcome'`). Judging by attachment keeps
                // a possessive from shielding an empty pair
                // behind it (`session's ''`).
                let apostrophe = quote == 0
                    && !original.is_empty()
                    && (next_alnum || symmetric_quotes[quote].is_none());
                if apostrophe {
                    // A possessive/contraction apostrophe is
                    // a quote completed in this cluster, in
                    // every single-quote spelling: a further
                    // quote opening here (the second half of
                    // `session''`, a spaced stray, a stray of
                    // either kind) must close over a word or
                    // it is an empty pair spelled around the
                    // possessive parity. A following word
                    // character resets the cluster, so
                    // `session's` and `users' 'session'`
                    // stand. It counts as a completion in
                    // its cluster for the dangling judgement
                    // below, across kinds and categories.
                    completed_clusters.push(word_chars);
                } else {
                    // A closing quote counts in the cluster
                    // total past the single matched-completion
                    // allowance, like every other closer.
                    if symmetric_quotes[quote].is_some() {
                        if cluster_completion_credit {
                            cluster_completion_credit = false;
                        } else {
                            cluster_total += 1;
                        }
                    }
                    match symmetric_quotes[quote].take() {
                        // Closing at the count it opened at
                        // held no word: an empty pair.
                        Some(opened_at) if opened_at == word_chars => {
                            unknown_content = true;
                            completed_clusters.push(word_chars);
                        }
                        Some(_) => {
                            completed_clusters.push(word_chars);
                        }
                        None => {
                            symmetric_quotes[quote] = Some(word_chars);
                            cluster_total += 1;
                        }
                    }
                }
            } else if let Some((pair, opens)) = pair_glyph(c) {
                // Same pair class and direction repeated in
                // a cluster, in any spelling, is a repeated
                // separator; distinct pairs nest and a close
                // beside the next open stays structural.
                if pair_cluster_glyphs.contains(&(pair, opens)) {
                    unknown_content = true;
                } else {
                    pair_cluster_glyphs.push((pair, opens));
                }
                if opens {
                    cluster_total += 1;
                    pair_stack.push((pair, word_chars));
                } else if pair_stack
                    .last()
                    .is_some_and(|&(open_pair, _)| open_pair == pair)
                {
                    // A matched closer spends the cluster's
                    // single completion allowance; further
                    // closers count in the cluster total.
                    if cluster_completion_credit {
                        cluster_completion_credit = false;
                    } else {
                        cluster_total += 1;
                    }
                    let (_, opened_at) = pair_stack.pop().unwrap_or((pair, word_chars));
                    completed_clusters.push(word_chars);
                    if opened_at == word_chars {
                        unknown_content = true;
                    }
                } else {
                    // An unmatched pair glyph is unpaired
                    // blank content and counts in full.
                    cluster_total += 1;
                    dangling_clusters.push(word_chars);
                }
            }
            flush(&mut original, &mut skeleton, &mut words);
        } else if splice_mark {
            // Judged by category, total over the admitted
            // combining blocks (see [`combining_judgement`]):
            // a symbol mark, an arrow/harpoon spelling not
            // between letters, or any mark with no word
            // attached — standalone behind a benign word or
            // preposed before one — is unknown content: the
            // blank or symbol spelled in combining form,
            // dropped at weight zero behind a benign word
            // no longer. Format marks never reach here;
            // the format/control branch above judged them.
            let judgement = combining_judgement(c);
            if original.is_empty()
                || judgement == CombiningJudgement::Symbol
                || (judgement == CombiningJudgement::Arrow && !next_alnum)
            {
                unknown_content = true;
                combining_run = 0;
                flush(&mut original, &mut skeleton, &mut words);
            } else if let CombiningJudgement::Mask(weight) = judgement {
                // A mask-class combining mark glued to a word
                // joins the mask cluster by weight, like its
                // spacing spelling: a single weight-one glued
                // mark stands as one structural mark, a
                // repeated or double-line spelling is blank
                // content. The word stays in progress, so
                // the spliced word still judges as written.
                mask_cluster_weight += weight;
                cluster_total += weight;
                if mask_cluster_weight > 1 {
                    unknown_content = true;
                }
            }
            if !original.is_empty() {
                // Stacked on one base letter past a diacritic
                // spelling (three marks), a combining mark is
                // blank content spelled in combining form,
                // repeated, mixed, or as combining letters.
                combining_run += 1;
                if combining_run > 3 {
                    unknown_content = true;
                }
            }
        // Attached to a word, a diacritic combining mark
        // is dropped without splitting: the spliced word
        // rejoins and judges as written.
        } else if c.is_alphanumeric() || foldable {
            // Word characters proper. Combining marks never
            // reach here, even the alphabetic spellings
            // (combining letters, script vowel points,
            // ypogegrammeni): the splice branch above judged
            // them by category, so a vocalized or
            // letter-spliced word rejoins and judges as
            // written instead of turning unknown.
            mask_cluster_weight = 0;
            cluster_total = 0;
            cluster_completion_credit = true;
            combining_run = 0;
            separator_cluster.clear();
            pair_cluster_glyphs.clear();
            word_chars += 1;
            original.push(fold_original_char(c));
            fold_skeleton_char(c, &mut skeleton);
        } else {
            // Symbol/emoji/mask/private-use content: a word
            // boundary the classifier cannot read.
            unknown_content = true;
            combining_run = 0;
            flush(&mut original, &mut skeleton, &mut words);
        }
        // Separator salad: separator, mask, quote, and pair
        // glyphs accumulated in one cluster past the
        // structural bound (`?!:`, plus the single matched
        // completion) are blank content spelled with
        // separator glyphs, whether they repeat a class or
        // tour the classes and categories.
        if cluster_total > 3 {
            unknown_content = true;
        }
    }
    flush(&mut original, &mut skeleton, &mut words);
    // Dangling quote/pair glyphs judge across kinds and
    // categories in their cluster (the word-character count
    // when the glyph appeared; only a word character ends a
    // cluster, so spaced or separator-interspersed spellings
    // judge with their glued twins): two glyphs in one
    // cluster that complete nothing — a cross-kind empty
    // pair (`session"'`), a reversed or unclosed pair
    // (`Welcome )(:`, `Welcome ([session`), quote-plus-pair
    // (`session('`) — or one dangling glyph in a cluster
    // that also completed a quote/pair or a possessive
    // (`session'\u{2019}`, `session')`, `"session" (`,
    // `(session) '`, a quote reopened after a completion
    // and never closed) are the empty pair spelled across
    // kinds/categories. One stray glyph stands; matched or
    // nested pairs, quoted words, adjacent bracketed words,
    // and a quoted/bracketed word after a possessive match
    // on both sides of their shared cluster and never land
    // here as dangling.
    dangling_clusters.extend(pair_stack.iter().map(|&(_, cluster)| cluster));
    dangling_clusters.extend(symmetric_quotes.iter().flatten().copied());
    dangling_clusters.sort_unstable();
    completed_clusters.sort_unstable();
    completed_clusters.dedup();
    if dangling_clusters.windows(2).any(|pair| pair[0] == pair[1])
        || dangling_clusters
            .iter()
            .any(|cluster| completed_clusters.binary_search(cluster).is_ok())
    {
        unknown_content = true;
    }
    (words, unknown_content)
}

/// Stem candidates for one form: the form itself plus
/// plural/derivational folds (`tokens` -> `token`,
/// `authentication` -> `auth`, `coding` -> `code`).
/// Candidates only ever *match* the classified vocabularies,
/// so an over-generated stem is harmless unless the
/// remainder itself is a classified word.
fn stem_candidates(form: &str) -> Vec<String> {
    let mut out = vec![form.to_string()];
    let push = |s: &str, out: &mut Vec<String>| {
        if s.chars().count() >= 2 && !out.iter().any(|o| o == s) {
            out.push(s.to_string());
        }
    };
    if let Some(stem) = form.strip_suffix("ies") {
        push(&format!("{stem}y"), &mut out);
    }
    for suffix in [
        "entication",
        "enticator",
        "orization",
        "orisation",
        "ization",
        "isation",
        "ication",
        "ation",
        "ition",
        "izing",
        "ising",
        "ized",
        "ised",
        "izer",
        "iser",
        "ize",
        "ise",
        "ingly",
        "ing",
        "edly",
        "ed",
        "ers",
        "er",
        "est",
        "ly",
        "ness",
        "ments",
        "ment",
        "ities",
        "ity",
        "ful",
        "less",
        "able",
        "ible",
        "ous",
        "ive",
        "ists",
        "ist",
        "ism",
        "ship",
        "hood",
        "dom",
        "es",
        "en",
        "s",
        "e",
        "n",
    ] {
        if let Some(stem) = form.strip_suffix(suffix) {
            push(stem, &mut out);
            // `coding`/`naming` drop a silent e.
            push(&format!("{stem}e"), &mut out);
        }
    }
    out
}

fn word_in(form: &str, vocab: &[&str]) -> bool {
    stem_candidates(form)
        .iter()
        .any(|c| vocab.contains(&c.as_str()))
}

/// Benign matching is exact-or-plural only. Stemming the
/// restrictive vocabularies fails closed (more words judge
/// secret/identity), but stemming benign would fail open:
/// derivational kin (`typing`, `hosting`, `welcoming`)
/// must not stand visible on a benign root's authority.
/// Plurals (`sessions`, `attempts`) still stand.
fn benign_word_in(form: &str) -> bool {
    if BENIGN_WORDS.contains(&form) {
        return true;
    }
    let plural = form
        .strip_suffix("ies")
        .map(|stem| format!("{stem}y"))
        .or_else(|| form.strip_suffix("es").map(str::to_string))
        .or_else(|| form.strip_suffix('s').map(str::to_string));
    plural.is_some_and(|stem| BENIGN_WORDS.contains(&stem.as_str()))
}

/// Class of one compound part, or `None` if the part is not
/// a known stem. A one-letter linking `s`/`e` between parts
/// (`gebruikersnaam`, `toegangscode`) is neutral.
fn part_class(part: &str) -> Option<PromptClass> {
    if part == "s" || part == "e" {
        return Some(PromptClass::Neutral);
    }
    if word_in(part, SECRET_WORDS) {
        Some(PromptClass::Secret)
    } else if word_in(part, IDENTITY_WORDS) {
        Some(PromptClass::Identity)
    } else if benign_word_in(part) {
        Some(PromptClass::Benign)
    } else if word_in(part, FILLER_WORDS) || NEUTRAL_PARTS.contains(&part) {
        Some(PromptClass::Neutral)
    } else {
        None
    }
}

/// Compound segmentation: a fused word that splits wholly
/// into known stems judges by its most restrictive part
/// (`codeword`/`keyword`/`keyphrase`/`keypair` secret,
/// `username`/`benutzername` identity, `enterpassword`
/// secret). A word that does not segment (`monkey`,
/// `barcode`, `keyboard`) stays unclassified and refuses
/// both kinds, rather than guessing from a suffix.
fn segment_class(form: &str) -> Option<PromptClass> {
    let chars: Vec<char> = form.chars().collect();
    let n = chars.len();
    if !(4..=48).contains(&n) || !chars.iter().all(|c| c.is_alphanumeric()) {
        return None;
    }
    // dp[pos] = bitmask of classes achievable segmenting
    // form[pos..] into >=1 parts; bit k = PromptClass k.
    let mut dp = vec![0u8; n + 1];
    dp[n] = 1 << (PromptClass::Neutral as u8);
    for pos in (0..n).rev() {
        let mut mask = 0u8;
        for end in (pos + 1)..=n {
            if dp[end] == 0 || (end - pos < 2 && pos == 0) || (end - pos < 2 && end == n) {
                continue;
            }
            let part: String = chars[pos..end].iter().collect();
            let Some(class) = part_class(&part) else {
                continue;
            };
            for suffix in 0..=3u8 {
                if dp[end] & (1 << suffix) != 0 {
                    mask |= 1 << (class as u8).max(suffix);
                }
            }
        }
        dp[pos] = mask;
    }
    // A single-part "segmentation" is the word itself,
    // already judged by vocabulary; require a real split
    // by checking some proper prefix part leads somewhere.
    let segmented = (2..n).any(|end| {
        dp[end] != 0 && {
            let part: String = chars[..end].iter().collect();
            part_class(&part).is_some()
        }
    });
    if !segmented {
        return None;
    }
    [
        PromptClass::Secret,
        PromptClass::Identity,
        PromptClass::Benign,
    ]
    .into_iter()
    .find(|class| dp[0] & (1 << (*class as u8)) != 0)
}

fn classify_word(word: &PromptWord) -> Option<PromptClass> {
    // A bare number names nothing: neutral like filler, so
    // "step 2 password:" still judges secret but "1234:",
    // "enter 1:" and "step 2:" refuse both kinds instead of
    // collecting echoed with nothing naming the answer.
    if word
        .forms
        .iter()
        .any(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
    {
        return Some(PromptClass::Neutral);
    }
    let mut best: Option<PromptClass> = None;
    macro_rules! consider {
        ($class:expr) => {
            if best.is_none_or(|b| $class > b) {
                best = Some($class);
            }
        };
    }
    for form in &word.forms {
        if word_in(form, SECRET_WORDS) {
            consider!(PromptClass::Secret);
        } else if word_in(form, IDENTITY_WORDS) {
            consider!(PromptClass::Identity);
        } else if benign_word_in(form) {
            consider!(PromptClass::Benign);
        } else if word_in(form, FILLER_WORDS) {
            consider!(PromptClass::Neutral);
        }
    }
    if best.is_some() {
        return best;
    }
    for form in &word.forms {
        if let Some(class) = segment_class(form) {
            consider!(class);
        }
    }
    best
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PromptJudgement {
    secret: bool,
    identity: bool,
    benign: bool,
    unknown: bool,
}

fn classify_prompt(lower: &str) -> PromptJudgement {
    let (words, unknown_content) = prompt_words(lower);
    let mut judgement = PromptJudgement {
        unknown: unknown_content,
        ..PromptJudgement::default()
    };
    if words.is_empty() {
        judgement.unknown = true;
        return judgement;
    }
    let phrase_at = |i: usize, phrases: &[&[&str]]| -> Option<usize> {
        phrases.iter().find_map(|phrase| {
            (i + phrase.len() <= words.len()
                && phrase
                    .iter()
                    .enumerate()
                    .all(|(j, token)| words[i + j].forms.iter().any(|f| word_in(f, &[*token]))))
            .then_some(phrase.len())
        })
    };
    let mut i = 0;
    while i < words.len() {
        if let Some(len) = phrase_at(i, SECRET_PHRASES) {
            judgement.secret = true;
            i += len;
            continue;
        }
        if let Some(len) = phrase_at(i, IDENTITY_PHRASES) {
            judgement.identity = true;
            i += len;
            continue;
        }
        match classify_word(&words[i]) {
            Some(PromptClass::Secret) => judgement.secret = true,
            Some(PromptClass::Identity) => judgement.identity = true,
            Some(PromptClass::Benign) => judgement.benign = true,
            Some(PromptClass::Neutral) => {}
            None => judgement.unknown = true,
        }
        i += 1;
    }
    judgement
}

/// Prompt text naming a secret (see [`classify_prompt`]).
#[cfg(test)]
fn prompt_secret_terms(lower: &str) -> bool {
    classify_prompt(lower).secret
}

/// Prompt text naming the account identity.
fn prompt_username_terms(lower: &str) -> bool {
    classify_prompt(lower).identity
}

/// Whether a prompt's kind matches its text, failing closed
/// on unknown or mixed secret+identity text: a visible
/// prompt must positively be identity/benign with no secret
/// word; a secret prompt must positively name a secret with
/// no identity word. Info/error collect no answer.
fn prompt_kind_matches(kind: AuthMessageKind, lower: &str) -> bool {
    match kind {
        AuthMessageKind::Info | AuthMessageKind::Error => true,
        AuthMessageKind::Visible => {
            let j = classify_prompt(lower);
            !j.secret && !j.unknown && (j.identity || j.benign)
        }
        AuthMessageKind::Secret => {
            let j = classify_prompt(lower);
            j.secret && !j.identity && !j.unknown
        }
    }
}

/// Decode one response payload (JSON, without the length prefix).
pub fn decode_response(payload: &[u8]) -> Result<GreetdResponse> {
    if payload.len() > MAX_PAYLOAD {
        return Err(GreetdError::Protocol("payload exceeds cap".into()));
    }
    let text = std::str::from_utf8(payload)
        .map_err(|_| GreetdError::Protocol("payload is not UTF-8".into()))?;
    let mut p = JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    // Peer strings are wiped when this drops, on success and
    // on every protocol-error exit alike: a hostile peer can
    // echo a credential back in a field we then refuse.
    struct PeerFields(Vec<(String, String)>);
    impl Drop for PeerFields {
        fn drop(&mut self) {
            for (k, v) in &mut self.0 {
                wipe_string(k);
                wipe_string(v);
            }
        }
    }
    let mut fields = PeerFields(Vec::with_capacity(MAX_FIELDS));
    p.expect(b'{')?;
    p.ws();
    if p.pos < p.bytes.len() && p.bytes[p.pos] == b'}' {
        p.pos += 1;
    } else {
        loop {
            let key = p.string()?;
            p.expect(b':')?;
            // greetd responses are flat string-valued objects.
            // A non-string value is a protocol violation here,
            // not something to skip silently.
            let value = p.string()?;
            if fields.0.len() >= MAX_FIELDS {
                return Err(GreetdError::Protocol("too many response fields".into()));
            }
            if fields.0.iter().any(|(k, _)| *k == key) {
                // Do not echo the peer-controlled key into an
                // error that may be logged (unbounded, spoofing).
                return Err(GreetdError::Protocol("duplicate response field".into()));
            }
            fields.0.push((key, value));
            p.ws();
            if p.pos < p.bytes.len() && p.bytes[p.pos] == b',' {
                p.pos += 1;
                continue;
            }
            p.expect(b'}')?;
            break;
        }
    }
    p.ws();
    if p.pos != p.bytes.len() {
        return Err(GreetdError::Protocol(
            "trailing bytes after JSON object".into(),
        ));
    }
    let get = |name: &str| {
        fields
            .0
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    // Only the fields greetd-ipc(7) defines per response type.
    let allowed: &[&str] = match get("type") {
        Some("success") => &["type"],
        Some("error") => &["type", "error_type", "description"],
        Some("auth_message") => &["type", "auth_message_type", "auth_message"],
        _ => &[],
    };
    if !allowed.is_empty() && fields.0.iter().any(|(k, _)| !allowed.contains(&k.as_str())) {
        return Err(GreetdError::Protocol(
            "response carries an undefined field".into(),
        ));
    }
    // Peer text is painted on the login screen: bound it and
    // refuse terminal-escape / bidi-spoofing content outright.
    let peer_text = |name: &str| -> Result<String> {
        let value =
            get(name).ok_or_else(|| GreetdError::Protocol(format!("response missing {name}")))?;
        if value.len() > MAX_MESSAGE_LEN
            || value.matches('\n').count() > 8
            || value.chars().all(|c| matches!(c, ' ' | '\n' | '\t'))
            || value
                .chars()
                .any(|c| (c.is_control() && !matches!(c, '\n' | '\t')) || crate::is_format_spoof(c))
        {
            return Err(GreetdError::Protocol(format!(
                "response {name} is oversized or contains control/format characters"
            )));
        }
        Ok(value.to_string())
    };
    match get("type") {
        Some("success") => Ok(GreetdResponse::Success),
        Some("error") => {
            let kind = match get("error_type") {
                Some("auth_error") => GreetdErrorKind::Auth,
                Some("error") => GreetdErrorKind::General,
                Some(other) => {
                    // greetd error kinds are snake_case tokens;
                    // an empty/uppercase/digit-led spelling is a
                    // second spelling, not a future kind.
                    let mut bytes = other.bytes();
                    if other.len() > 64
                        || !bytes.next().is_some_and(|b| b.is_ascii_lowercase())
                        || !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    {
                        return Err(GreetdError::Protocol(
                            "error_type is not a plain identifier".into(),
                        ));
                    }
                    GreetdErrorKind::Unknown(other.to_string())
                }
                None => return Err(GreetdError::Protocol("error without error_type".into())),
            };
            Ok(GreetdResponse::Error {
                kind,
                description: peer_text("description")?,
            })
        }
        Some("auth_message") => {
            let kind = get("auth_message_type")
                .and_then(AuthMessageKind::from_wire)
                .ok_or_else(|| {
                    GreetdError::Protocol("auth_message with unknown auth_message_type".into())
                })?;
            let message = peer_text("auth_message")?;
            let mut lower = message.to_ascii_lowercase();
            let kind_matches = prompt_kind_matches(kind, &lower);
            wipe_string(&mut lower);
            if !kind_matches {
                return Err(GreetdError::Protocol(
                    "auth prompt kind does not match prompt text".into(),
                ));
            }
            Ok(GreetdResponse::AuthMessage { kind, message })
        }
        Some(_) => Err(GreetdError::Protocol("unknown response type".into())),
        None => Err(GreetdError::Protocol("response without type".into())),
    }
}

// ---------- conversation state machine ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConversationState {
    Idle,
    /// create_session/post sent or prompt outstanding.
    Authenticating {
        pending: Option<AuthMessageKind>,
    },
    /// PAM succeeded; start_session may be sent.
    Authenticated,
    /// start_session sent, awaiting its success.
    Starting,
    /// Session started; greeter should exit.
    Started,
    /// Authentication failed (auth_error). Begin again to retry.
    AuthFailed,
    /// General/protocol failure. Fail closed.
    Failed,
    Cancelled,
}

/// What the greeter UI should do after a response.
/// Not `Clone`, like [`GreetdResponse`]: prompt/description
/// text is single-owner.
#[derive(PartialEq, Eq)]
pub enum ConversationEvent {
    /// Show this PAM prompt/message and collect an answer
    /// (or acknowledge, for info/error).
    Prompt {
        kind: AuthMessageKind,
        message: String,
    },
    /// Authenticated: offer/start the chosen session.
    Authenticated,
    /// Session is starting; exit the greeter.
    Started,
    /// Attempt rejected by PAM. Message is greetd's description;
    /// UI copy must not leak more than PAM disclosed.
    AuthFailed {
        description: String,
    },
    Failed {
        description: String,
    },
    Cancelled,
}

impl fmt::Debug for ConversationEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prompt { kind, .. } => {
                write!(
                    f,
                    "ConversationEvent::Prompt {{ kind: {kind:?}, message: <redacted> }}"
                )
            }
            Self::Authenticated => write!(f, "ConversationEvent::Authenticated"),
            Self::Started => write!(f, "ConversationEvent::Started"),
            Self::AuthFailed { .. } => {
                write!(
                    f,
                    "ConversationEvent::AuthFailed {{ description: <redacted> }}"
                )
            }
            Self::Failed { .. } => {
                write!(f, "ConversationEvent::Failed {{ description: <redacted> }}")
            }
            Self::Cancelled => write!(f, "ConversationEvent::Cancelled"),
        }
    }
}

/// Pure conversation guard: validates every transition before a
/// byte is sent, so UI bugs cannot send `start_session` before
/// PAM success or answer a secret prompt visibly.
pub struct GreetdConversation {
    state: ConversationState,
    prompts: usize,
    secret_prompts: usize,
    /// Username this conversation authenticated (bound at
    /// `begin`, cleared on cancel/failure): the UI can
    /// verify the session it starts is for the user PAM
    /// actually checked, not a mid-conversation switch.
    username: Option<String>,
    /// Cumulative PAM auth failures on this connection.
    /// PAM faillock owns real lockout, but the client must
    /// not offer unbounded guessing cycles if faillock is
    /// absent/misconfigured: `begin` refuses past the cap
    /// and the greeter must reconnect (and ideally delay).
    failed_attempts: usize,
    /// The outstanding visible prompt names the account
    /// identity (username/login id/...): its answer must be
    /// the username this session was created for, or PAM
    /// could authenticate a different user than the one
    /// bound here and later started.
    pending_username_prompt: bool,
}

/// Auth failures allowed per connection before `begin`
/// refuses further attempts.
pub const MAX_FAILED_ATTEMPTS: usize = 10;

impl fmt::Debug for GreetdConversation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GreetdConversation")
            .field("state", &self.state)
            .field("prompts", &self.prompts)
            .field("secret_prompts", &self.secret_prompts)
            .field("username", &self.username.as_ref().map(|_| "<redacted>"))
            .field("failed_attempts", &self.failed_attempts)
            .field("pending_username_prompt", &self.pending_username_prompt)
            .finish()
    }
}

impl Default for GreetdConversation {
    fn default() -> Self {
        Self::new()
    }
}

impl GreetdConversation {
    pub fn new() -> Self {
        GreetdConversation {
            state: ConversationState::Idle,
            prompts: 0,
            secret_prompts: 0,
            username: None,
            failed_attempts: 0,
            pending_username_prompt: false,
        }
    }
    pub fn state(&self) -> ConversationState {
        self.state
    }
    pub fn failed_attempts(&self) -> usize {
        self.failed_attempts
    }
    /// Username bound to the current/last conversation.
    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    /// Drop the bound username, wiping its buffer: identity
    /// residue has no business outliving the attempt.
    fn clear_username(&mut self) {
        if let Some(mut name) = self.username.take() {
            wipe_string(&mut name);
        }
        self.pending_username_prompt = false;
    }

    pub fn begin(&mut self, username: &str) -> Result<()> {
        validate_username(username)?;
        if self.failed_attempts >= MAX_FAILED_ATTEMPTS {
            return Err(GreetdError::Invalid(
                "too many failed attempts on this connection; reconnect after a delay".into(),
            ));
        }
        match self.state {
            // Not Failed: a protocol/transport failure desyncs
            // the stream, and a stale queued response (e.g. a
            // success) could otherwise be read as the answer to
            // a new create_session, authenticating without PAM.
            // Reconnect instead. AuthFailed/Cancelled are clean:
            // their final response was consumed.
            ConversationState::Idle
            | ConversationState::AuthFailed
            | ConversationState::Cancelled => {
                self.state = ConversationState::Authenticating { pending: None };
                self.prompts = 0;
                self.secret_prompts = 0;
                self.clear_username();
                self.username = Some(username.to_string());
                Ok(())
            }
            other => Err(GreetdError::Invalid(format!(
                "create_session not allowed from {other:?}; cancel first"
            ))),
        }
    }

    pub fn check_answer(&self, answer: &AuthAnswer) -> Result<()> {
        let pending = match self.state {
            ConversationState::Authenticating { pending } => pending,
            other => {
                return Err(GreetdError::Invalid(format!(
                    "no auth prompt outstanding in {other:?}"
                )))
            }
        };
        // Validate content here, not only in encode: an answer
        // refused after mark_answer_sent would consume the
        // prompt with nothing sent, wedging the conversation.
        // An empty secret/visible answer consumes a PAM
        // (faillock) attempt on a stray Enter; refuse locally.
        match answer {
            AuthAnswer::Secret(s) if s.is_empty() => {
                return Err(GreetdError::Invalid("empty secret answer".into()));
            }
            AuthAnswer::Visible(s) if s.trim().is_empty() => {
                return Err(GreetdError::Invalid("empty visible answer".into()));
            }
            _ => {}
        }
        if let AuthAnswer::Visible(s) = answer {
            if s.len() > MAX_ANSWER
                || s.chars()
                    .any(|c| c.is_control() || crate::is_format_spoof(c))
            {
                return Err(GreetdError::Invalid(
                    "visible answer too long or contains control/format characters".into(),
                ));
            }
        }
        let ok = matches!(
            (pending, answer),
            (Some(AuthMessageKind::Secret), AuthAnswer::Secret(_))
                | (Some(AuthMessageKind::Visible), AuthAnswer::Visible(_))
                | (Some(AuthMessageKind::Info), AuthAnswer::None)
                | (Some(AuthMessageKind::Error), AuthAnswer::None)
        );
        if ok
            && self.pending_username_prompt
            && matches!(
                answer,
                AuthAnswer::Visible(s) if Some(s.as_str()) != self.username.as_deref()
            )
        {
            // Never echo the typed name: it may be a
            // credential typed into the wrong prompt.
            return Err(GreetdError::Invalid(
                "visible username answer does not match the session username".into(),
            ));
        }
        if ok {
            Ok(())
        } else {
            Err(GreetdError::Invalid(format!(
                "answer kind does not match pending prompt {pending:?}"
            )))
        }
    }

    /// The outstanding prompt has been answered and the answer is
    /// on the wire; the next response is in sequence only from
    /// here. Called by the transport after `check_answer`.
    pub fn mark_answer_sent(&mut self) {
        self.pending_username_prompt = false;
        if let ConversationState::Authenticating { pending } = &mut self.state {
            *pending = None;
        }
    }

    pub fn check_start(&self, cmd: &[String], env: &[String]) -> Result<()> {
        validate_start(cmd, env)?;
        if self.state != ConversationState::Authenticated {
            return Err(GreetdError::Invalid(format!(
                "start_session requires PAM success first (state {:?})",
                self.state
            )));
        }
        Ok(())
    }

    /// Only reachable from `Authenticated`: an unguarded
    /// transition here would let any caller forge the
    /// post-PAM-success state without a conversation.
    pub fn mark_starting(&mut self) -> bool {
        if self.state != ConversationState::Authenticated {
            return false;
        }
        self.state = ConversationState::Starting;
        true
    }

    pub fn cancel(&mut self) -> Result<()> {
        match self.state {
            ConversationState::Authenticating { .. }
            | ConversationState::Authenticated
            // AuthFailed is clean (the error response was
            // consumed, no session is live at greetd), so
            // cancelling is a local no-op, not an error the
            // UI cleanup path has to special-case. Failed is
            // NOT here: its stream is desynced and claiming
            // Cancelled would let begin() reuse it.
            | ConversationState::AuthFailed => {
                self.clear_username();
                self.state = ConversationState::Cancelled;
                Ok(())
            }
            ConversationState::Idle | ConversationState::Cancelled => Ok(()),
            // A refused cancel (e.g. after Started) must not
            // erase the record of whose session is running.
            other => Err(GreetdError::Invalid(format!(
                "cannot cancel from {other:?}"
            ))),
        }
    }

    /// Transport died mid-conversation: fail closed.
    pub fn mark_transport_failed(&mut self) {
        if !matches!(
            self.state,
            ConversationState::Started | ConversationState::Cancelled
        ) {
            self.clear_username();
            self.state = ConversationState::Failed;
        }
    }

    pub fn on_response(&mut self, resp: GreetdResponse) -> Result<ConversationEvent> {
        match (self.state, resp) {
            (
                ConversationState::Authenticating { pending: None },
                GreetdResponse::AuthMessage { kind, message },
            ) => {
                // Same kind/text judgement as decode, for
                // responses constructed without the codec:
                // a visible secret prompt or masked identity
                // prompt never reaches the UI.
                let mut lower = message.to_ascii_lowercase();
                let kind_matches = prompt_kind_matches(kind, &lower);
                wipe_string(&mut lower);
                if !kind_matches {
                    self.state = ConversationState::Failed;
                    self.clear_username();
                    return Err(GreetdError::Protocol(
                        "auth prompt kind does not match prompt text".into(),
                    ));
                }
                self.prompts += 1;
                if kind == AuthMessageKind::Secret {
                    self.secret_prompts += 1;
                }
                if self.prompts > MAX_PROMPTS || self.secret_prompts > MAX_SECRET_PROMPTS {
                    self.state = ConversationState::Failed;
                    self.clear_username();
                    return Err(GreetdError::Protocol(
                        "PAM conversation exceeded the prompt cap".into(),
                    ));
                }
                self.pending_username_prompt = kind == AuthMessageKind::Visible && {
                    let mut lower = message.to_ascii_lowercase();
                    let named = prompt_username_terms(&lower);
                    wipe_string(&mut lower);
                    named
                };
                self.state = ConversationState::Authenticating {
                    pending: Some(kind),
                };
                Ok(ConversationEvent::Prompt { kind, message })
            }
            (ConversationState::Authenticating { pending: None }, GreetdResponse::Success) => {
                self.state = ConversationState::Authenticated;
                Ok(ConversationEvent::Authenticated)
            }
            (ConversationState::Starting, GreetdResponse::Success) => {
                self.state = ConversationState::Started;
                Ok(ConversationEvent::Started)
            }
            (_, GreetdResponse::Error { kind, description })
                if matches!(
                    self.state,
                    ConversationState::Authenticating { .. }
                        | ConversationState::Authenticated
                        | ConversationState::Starting
                ) =>
            {
                if kind == GreetdErrorKind::Auth
                    && matches!(self.state, ConversationState::Authenticating { .. })
                {
                    self.state = ConversationState::AuthFailed;
                    self.clear_username();
                    self.failed_attempts = self.failed_attempts.saturating_add(1);
                    Ok(ConversationEvent::AuthFailed { description })
                } else {
                    self.state = ConversationState::Failed;
                    self.clear_username();
                    Ok(ConversationEvent::Failed { description })
                }
            }
            (state, resp) => {
                self.state = ConversationState::Failed;
                self.clear_username();
                let _ = resp;
                Err(GreetdError::Protocol(format!(
                    "response out of sequence in state {state:?}"
                )))
            }
        }
    }
}

// ---------- transport ----------

/// Blocking greetd client over any stream (Unix socket in
/// production, socketpair/pipe in tests). One request, one
/// response — greetd's protocol is strictly request/response.
///
/// Deadline limit: the per-request deadline is enforced
/// between stream calls, so it only bounds a stream whose
/// individual `read`/`write`/`flush` calls return (the
/// `connect_path` socket sets 5s syscall timeouts). A stream
/// that blocks forever inside one call blocks the client
/// past the deadline; there is no async runtime here to
/// preempt it.
pub struct GreetdClient<S: Read + Write> {
    stream: S,
    conversation: GreetdConversation,
    /// Overall per-request deadline. Per-syscall socket
    /// timeouts alone let a trickling peer (1 byte per
    /// timeout window) hold a frame indefinitely.
    deadline: std::time::Duration,
}

impl<S: Read + Write> GreetdClient<S> {
    pub fn new(stream: S) -> Self {
        Self::with_deadline(stream, std::time::Duration::from_secs(120))
    }
    /// Per-request deadline, clamped to 1s..=600s: below 1s
    /// no PAM stack answers, above 600s a stuck peer holds
    /// the greeter screen hostage.
    pub fn with_deadline(stream: S, deadline: std::time::Duration) -> Self {
        GreetdClient {
            stream,
            conversation: GreetdConversation::new(),
            deadline: deadline.clamp(
                std::time::Duration::from_secs(1),
                std::time::Duration::from_secs(600),
            ),
        }
    }
    fn write_all_deadline(&mut self, mut buf: &[u8], end: std::time::Instant) -> io::Result<()> {
        while !buf.is_empty() {
            match self.stream.write(buf) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "greetd stream closed on write",
                    ));
                }
                Ok(n) if n > buf.len() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "greetd stream wrote more than offered",
                    ));
                }
                Ok(n) => buf = &buf[n..],
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::Interrupted =>
                {
                    if std::time::Instant::now() >= end {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "greetd request deadline exceeded",
                        ));
                    }
                    // WouldBlock retry without waiting is a
                    // busy-spin for the whole deadline.
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(e) => return Err(e),
            }
            if std::time::Instant::now() >= end && !buf.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "greetd request deadline exceeded",
                ));
            }
        }
        // Flush inside the same deadline: a flush that
        // blocks past it is a deadline failure, and flush
        // errors are not success.
        if std::time::Instant::now() >= end {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "greetd request deadline exceeded",
            ));
        }
        self.stream.flush()
    }
    fn read_exact_deadline(&mut self, buf: &mut [u8], end: std::time::Instant) -> io::Result<()> {
        let mut filled = 0;
        while filled < buf.len() {
            match self.stream.read(&mut buf[filled..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "greetd stream closed mid-frame",
                    ));
                }
                Ok(n) if n > buf.len() - filled => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "greetd stream read more than offered",
                    ));
                }
                Ok(n) => filled += n,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut
                        || e.kind() == io::ErrorKind::Interrupted =>
                {
                    if std::time::Instant::now() >= end {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "greetd response deadline exceeded",
                        ));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(e) => return Err(e),
            }
            if std::time::Instant::now() >= end && filled < buf.len() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "greetd response deadline exceeded",
                ));
            }
        }
        Ok(())
    }
    pub fn state(&self) -> ConversationState {
        self.conversation.state()
    }
    /// Username bound to the current conversation.
    pub fn username(&self) -> Option<&str> {
        self.conversation.username()
    }

    fn roundtrip(&mut self, req: GreetdRequest) -> Result<ConversationEvent> {
        // The conversation state has already advanced for
        // this request (begin/mark_answer_sent/mark_starting),
        // so an encode failure must fail closed like a
        // transport failure; returning with the state wedged
        // mid-transition would let a later response be read
        // as the answer to a request never sent. The request
        // (and any secret in it) wipes on drop.
        let mut frame = match encode_request(&req) {
            Ok(frame) => frame,
            Err(e) => {
                self.conversation.mark_transport_failed();
                return Err(e);
            }
        };
        // The request (and any secret in it) is wiped here; the
        // frame is wiped after the write either way. Visible
        // answers / env values are plain Strings, so wipe them
        // explicitly instead of relying on drop.
        let mut req = req;
        match &mut req {
            GreetdRequest::CreateSession { username } => wipe_string(username),
            GreetdRequest::PostAnswer(AuthAnswer::Visible(s)) => wipe_string(s),
            GreetdRequest::StartSession { cmd, env } => {
                for s in cmd.iter_mut().chain(env.iter_mut()) {
                    wipe_string(s);
                }
            }
            _ => {}
        }
        drop(req);
        // One deadline for write+flush+read: separate write
        // and read deadlines doubled the documented bound.
        let end = std::time::Instant::now() + self.deadline;
        let write_result = self.write_all_deadline(&frame, end);
        wipe(&mut frame);
        wipe_spare(&mut frame);
        if let Err(e) = write_result {
            self.conversation.mark_transport_failed();
            return Err(GreetdError::Io(e));
        }
        let resp = match self.read_response(end) {
            Ok(r) => r,
            Err(e) => {
                self.conversation.mark_transport_failed();
                return Err(e);
            }
        };
        self.conversation.on_response(resp)
    }

    fn read_response(&mut self, end: std::time::Instant) -> Result<GreetdResponse> {
        // Caller-supplied deadline covers prefix+payload and
        // the preceding write: a trickling peer cannot reset
        // the clock per byte or per phase.
        let mut prefix = [0u8; 4];
        self.read_exact_deadline(&mut prefix, end)?;
        let len = u32::from_ne_bytes(prefix) as usize;
        if len == 0 || len > MAX_PAYLOAD {
            return Err(GreetdError::Protocol(format!(
                "response payload length {len} outside 1..={MAX_PAYLOAD}"
            )));
        }
        let mut payload = vec![0u8; len];
        let read = self.read_exact_deadline(&mut payload, end);
        let decoded = read
            .map_err(GreetdError::from)
            .and_then(|()| decode_response(&payload));
        wipe(&mut payload);
        wipe_spare(&mut payload);
        decoded
    }

    pub fn create_session(&mut self, username: &str) -> Result<ConversationEvent> {
        self.conversation.begin(username)?;
        self.roundtrip(GreetdRequest::CreateSession {
            username: username.to_string(),
        })
    }

    pub fn post_answer(&mut self, answer: AuthAnswer) -> Result<ConversationEvent> {
        // On mismatch the answer (incl. any secret) is dropped
        // and wiped; state is unchanged so the user can retype.
        if let Err(e) = self.conversation.check_answer(&answer) {
            let mut answer = answer;
            if let AuthAnswer::Visible(s) = &mut answer {
                wipe_string(s);
            }
            return Err(e);
        }
        self.conversation.mark_answer_sent();
        self.roundtrip(GreetdRequest::PostAnswer(answer))
    }

    pub fn start_session(&mut self, cmd: &[String], env: &[String]) -> Result<ConversationEvent> {
        self.conversation.check_start(cmd, env)?;
        if !self.conversation.mark_starting() {
            return Err(GreetdError::Invalid(
                "start_session requires PAM success first".into(),
            ));
        }
        self.roundtrip(GreetdRequest::StartSession {
            cmd: cmd.to_vec(),
            env: env.to_vec(),
        })
    }

    /// Cancel the in-progress attempt. greetd answers
    /// cancel_session with success; a transport failure while
    /// cancelling still leaves us Cancelled locally (fail closed:
    /// nothing was authenticated by cancelling).
    pub fn cancel_session(&mut self) -> Result<ConversationEvent> {
        let was_active = matches!(
            self.conversation.state(),
            ConversationState::Authenticating { .. } | ConversationState::Authenticated
        );
        self.conversation.cancel()?;
        if !was_active {
            return Ok(ConversationEvent::Cancelled);
        }
        // Bypass on_response: state is already Cancelled, and the
        // only legal reply is success.
        let mut frame = match encode_request(&GreetdRequest::CancelSession) {
            Ok(frame) => frame,
            Err(e) => {
                self.conversation.state = ConversationState::Failed;
                return Err(e);
            }
        };
        let end = std::time::Instant::now() + self.deadline;
        let result = self.write_all_deadline(&frame, end);
        wipe(&mut frame);
        wipe_spare(&mut frame);
        // Any failure here leaves the cancel reply unconsumed:
        // the stream is desynced, so mark Failed (begin()
        // refuses reuse) rather than cleanly Cancelled.
        if let Err(e) = result {
            self.conversation.state = ConversationState::Failed;
            return Err(GreetdError::from(e));
        }
        match self.read_response(end) {
            Ok(GreetdResponse::Success) => Ok(ConversationEvent::Cancelled),
            Ok(_other) => {
                self.conversation.state = ConversationState::Failed;
                Err(GreetdError::Protocol(
                    "cancel_session was not answered with success".into(),
                ))
            }
            Err(e) => {
                self.conversation.state = ConversationState::Failed;
                Err(e)
            }
        }
    }
}

/// Effective uid from `/proc/self/status` text: exactly one
/// `Uid:` line, tab-separated canonical decimal
/// real/effective/saved/fs fields. Anything else is not kernel
/// output and proves nothing about ownership.
#[cfg(unix)]
fn parse_euid(status: &str) -> Option<u32> {
    let mut lines = status.lines().filter(|l| l.starts_with("Uid:"));
    let line = lines.next()?;
    if lines.next().is_some() {
        return None;
    }
    let fields: Vec<&str> = line.strip_prefix("Uid:")?.split('\t').collect();
    // Kernel spelling: "Uid:\t<real>\t<effective>\t<saved>\t<fs>".
    if fields.len() != 5 || !fields[0].is_empty() {
        return None;
    }
    let canonical = |s: &str| -> Option<u32> {
        if s.is_empty()
            || !s.bytes().all(|b| b.is_ascii_digit())
            || (s.len() > 1 && s.starts_with('0'))
        {
            return None;
        }
        s.parse().ok()
    };
    for field in &fields[1..] {
        canonical(field)?;
    }
    canonical(fields[2])
}

#[cfg(unix)]
impl GreetdClient<std::os::unix::net::UnixStream> {
    /// Connect to `$GREETD_SOCK`. The path must be absolute
    /// (greetd sets `/run/greetd-<pid>.sock`); a relative or
    /// missing value means we are not running as a greeter and
    /// must not guess a socket.
    pub fn connect_env() -> Result<Self> {
        let path = std::env::var_os("GREETD_SOCK").ok_or_else(|| {
            GreetdError::Invalid("GREETD_SOCK is not set: not running under greetd".into())
        })?;
        Self::connect_path(std::path::Path::new(&path))
    }

    pub fn connect_path(path: &std::path::Path) -> Result<Self> {
        // Exact spelling greetd sets (`/run/greetd-<pid>.sock`):
        // `components()` normalises `//` and `/./` away, so judge
        // the raw spelling, not the normalised one. A dirty
        // spelling is a planted/foreign value, not greetd's.
        let clean_spelling = path.to_str().is_some_and(|s| {
            s.len() > 1
                && s.starts_with('/')
                && !s.ends_with('/')
                && !s.contains("//")
                && !s.split('/').any(|part| part == "." || part == "..")
                && !s
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || crate::is_format_spoof(c))
        });
        // Basename must be greetd's own spelling
        // (`greetd-<pid>.sock`): any other root/euid socket
        // (another service, a planted $HOME socket) is not
        // greetd, however clean its path.
        let basename_ok = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| {
                name.strip_prefix("greetd-")
                    .and_then(|rest| rest.strip_suffix(".sock"))
                    .is_some_and(|pid| {
                        !pid.is_empty()
                            && pid.len() <= 10
                            && pid.bytes().all(|b| b.is_ascii_digit())
                            && !pid.starts_with('0')
                    })
            });
        if !clean_spelling || !basename_ok {
            return Err(GreetdError::Invalid(
                "GREETD_SOCK path is not a clean absolute greetd-<pid>.sock path".into(),
            ));
        }
        // The socket must be a real socket owned by root or by
        // this user and not world-writable: GREETD_SOCK comes
        // from the environment, and connecting the greeter (and
        // the user's password) to an attacker-planted socket is
        // exactly the failure this check exists to prevent.
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            let md = std::fs::symlink_metadata(path).map_err(GreetdError::from)?;
            if !md.file_type().is_socket() || md.mode() & 0o022 != 0 {
                return Err(GreetdError::Invalid(
                    "GREETD_SOCK is not a socket free of group/world write".into(),
                ));
            }
            // On Linux the ownership check must not fail open:
            // an unreadable/unparseable /proc/self/status means
            // we cannot prove the socket is ours or root's, so
            // refuse rather than connect a password to it.
            // greetd is Linux-only and the ownership proof
            // below is Linux-shaped (/proc/self/status): on
            // other Unixes refuse rather than fail open to any
            // clean absolute socket path.
            #[cfg(not(target_os = "linux"))]
            {
                return Err(GreetdError::Invalid(
                    "GREETD_SOCK connect is only supported on Linux".into(),
                ));
            }
            #[cfg(target_os = "linux")]
            {
                let euid = std::fs::read_to_string("/proc/self/status")
                    .ok()
                    .and_then(|s| parse_euid(&s))
                    .ok_or_else(|| {
                        GreetdError::Invalid(
                            "cannot determine effective uid for GREETD_SOCK ownership".into(),
                        )
                    })?;
                // Every ancestor dir must be a real directory
                // (symlink_metadata: a symlinked ancestor fails
                // is_dir), not group/world-writable (socket swap
                // between check and connect through a writable
                // grandparent), nor owned by another user.
                let mut ancestor = path.parent();
                while let Some(dir) = ancestor {
                    if dir.as_os_str().is_empty() {
                        break;
                    }
                    let pmd = std::fs::symlink_metadata(dir).map_err(GreetdError::from)?;
                    if !pmd.is_dir()
                        || pmd.mode() & 0o022 != 0
                        || (pmd.uid() != 0 && pmd.uid() != euid)
                    {
                        return Err(GreetdError::Invalid(
                            concat!(
                                "GREETD_SOCK ancestor is not a trusted directory ",
                                "(symlink, other-owned, or group/world-writable)"
                            )
                            .into(),
                        ));
                    }
                    if dir == std::path::Path::new("/") {
                        break;
                    }
                    ancestor = dir.parent();
                }
                if md.uid() != 0 && md.uid() != euid {
                    return Err(GreetdError::Invalid(
                        "GREETD_SOCK socket is owned by another user".into(),
                    ));
                }
            }
        }
        // Blocking connect has no std timeout: run it on a
        // helper thread so a stuck/full-backlog socket cannot
        // hang the greeter indefinitely. On timeout the
        // thread is detached; if it later connects, the
        // stream drops and closes.
        let connect_path = path.to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        // Builder::spawn, not thread::spawn: failing to
        // create the helper thread (resource exhaustion
        // pre-login) is an error, not a greeter panic.
        std::thread::Builder::new()
            .name("greetd-connect".into())
            .spawn(move || {
                let _ = tx.send(std::os::unix::net::UnixStream::connect(&connect_path));
            })
            .map_err(GreetdError::from)?;
        let stream = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .map_err(|e| match e {
                std::sync::mpsc::RecvTimeoutError::Timeout => GreetdError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "greetd connect deadline exceeded",
                )),
                std::sync::mpsc::RecvTimeoutError::Disconnected => GreetdError::Io(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "greetd connect helper died before connecting",
                )),
            })??;
        // Short per-syscall timeouts; the client's overall
        // 120s request deadline (retrying WouldBlock) is the
        // real bound, so PAM faillock/smartcard delays still
        // fit while a trickling peer cannot reset the clock.
        let timeout = Some(std::time::Duration::from_secs(5));
        stream.set_read_timeout(timeout)?;
        stream.set_write_timeout(timeout)?;
        Ok(Self::new(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn frame(json: &str) -> Vec<u8> {
        let mut f = (json.len() as u32).to_ne_bytes().to_vec();
        f.extend_from_slice(json.as_bytes());
        f
    }

    /// Scripted peer: preloaded responses, captured requests.
    struct Script {
        read: Cursor<Vec<u8>>,
        written: Vec<u8>,
    }
    impl Read for Script {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.read.read(buf)
        }
    }
    impl Write for Script {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    fn scripted(responses: &[&str]) -> GreetdClient<Script> {
        let mut bytes = Vec::new();
        for r in responses {
            bytes.extend(frame(r));
        }
        GreetdClient::new(Script {
            read: Cursor::new(bytes),
            written: Vec::new(),
        })
    }
    fn requests(client: &GreetdClient<Script>) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = &client.stream.written[..];
        while rest.len() >= 4 {
            let len = u32::from_ne_bytes(rest[..4].try_into().unwrap()) as usize;
            out.push(String::from_utf8(rest[4..4 + len].to_vec()).unwrap());
            rest = &rest[4 + len..];
        }
        out
    }

    #[test]
    fn full_pam_conversation_info_secret_success_start() {
        let mut c = scripted(&[
            r#"{"type":"auth_message","auth_message_type":"info","auth_message":"Welcome"}"#,
            r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password: "}"#,
            r#"{"type":"success"}"#,
            r#"{"type":"success"}"#,
        ]);
        assert_eq!(
            c.create_session("roshan").unwrap(),
            ConversationEvent::Prompt {
                kind: AuthMessageKind::Info,
                message: "Welcome".into()
            }
        );
        // Info prompts take no answer; a secret here is refused
        // before anything is sent.
        let mut secret = SecretAnswer::new();
        assert!(secret.push('x'));
        assert!(c.post_answer(AuthAnswer::Secret(secret)).is_err());
        assert_eq!(requests(&c).len(), 1, "mismatch sent nothing");

        assert!(matches!(
            c.post_answer(AuthAnswer::None).unwrap(),
            ConversationEvent::Prompt {
                kind: AuthMessageKind::Secret,
                ..
            }
        ));
        let mut secret = SecretAnswer::new();
        for ch in "hunter2\"\\".chars() {
            assert!(secret.push(ch));
        }
        assert_eq!(format!("{secret:?}"), "SecretAnswer(<redacted>)");
        assert_eq!(
            c.post_answer(AuthAnswer::Secret(secret)).unwrap(),
            ConversationEvent::Authenticated
        );
        // Start is only legal now, with a validated env.
        assert!(c
            .start_session(&["/usr/bin/crabby-shell".into()], &["BAD-KEY=x".into()])
            .is_err());
        assert_eq!(
            c.start_session(
                &["/usr/bin/crabby-shell".into()],
                &["XDG_SESSION_TYPE=wayland".into()]
            )
            .unwrap(),
            ConversationEvent::Started
        );
        let reqs = requests(&c);
        assert_eq!(reqs[0], r#"{"type":"create_session","username":"roshan"}"#);
        assert_eq!(reqs[1], r#"{"type":"post_auth_message_response"}"#);
        // Secret is JSON-escaped on the wire (and only there).
        assert_eq!(
            reqs[2],
            r#"{"type":"post_auth_message_response","response":"hunter2\"\\"}"#
        );
        assert_eq!(
            reqs[3],
            r#"{"type":"start_session","cmd":["/usr/bin/crabby-shell"],"env":["XDG_SESSION_TYPE=wayland"]}"#
        );
    }

    #[test]
    fn auth_error_then_retry_and_cancel() {
        let mut c = scripted(&[
            r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password:"}"#,
            r#"{"type":"error","error_type":"auth_error","description":"Authentication failure"}"#,
            r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password:"}"#,
            r#"{"type":"success"}"#, // cancel answer
        ]);
        c.create_session("roshan").unwrap();
        let mut secret = SecretAnswer::new();
        secret.push('x');
        assert_eq!(
            c.post_answer(AuthAnswer::Secret(secret)).unwrap(),
            ConversationEvent::AuthFailed {
                description: "Authentication failure".into()
            }
        );
        assert_eq!(c.state(), ConversationState::AuthFailed);
        // Cannot start or answer after failure; can retry.
        assert!(c.start_session(&["sh".into()], &[]).is_err());
        c.create_session("roshan").unwrap();
        assert_eq!(c.cancel_session().unwrap(), ConversationEvent::Cancelled);
        assert_eq!(c.state(), ConversationState::Cancelled);
        assert_eq!(requests(&c).last().unwrap(), r#"{"type":"cancel_session"}"#);
    }

    #[test]
    fn out_of_sequence_and_bad_input_fail_closed() {
        // Success with no session in progress is a protocol error.
        let mut conv = GreetdConversation::new();
        assert!(conv.on_response(GreetdResponse::Success).is_err());
        assert_eq!(conv.state(), ConversationState::Failed);
        // Bad usernames never reach the wire.
        let mut c = scripted(&[]);
        for bad in ["", "a:b", "a/b", "a\nb"] {
            assert!(c.create_session(bad).is_err(), "{bad:?}");
        }
        assert!(requests(&c).is_empty());
        // Oversized / malformed responses.
        assert!(decode_response(b"not json").is_err());
        assert!(
            decode_response(br#"{"type":"auth_message","auth_message_type":"weird"}"#).is_err()
        );
        assert!(decode_response(br#"{"type":"success","type":"success"}"#).is_err());
        assert!(decode_response(br#"{"type":"success"} trailing"#).is_err());
        assert!(decode_response(br#"{"type":42}"#).is_err());
        // Unknown error_type is a general failure, not success.
        let mut c = scripted(&[r#"{"type":"error","error_type":"mystery","description":"?"}"#]);
        assert!(matches!(
            c.create_session("roshan").unwrap(),
            ConversationEvent::Failed { .. }
        ));
    }

    #[test]
    fn json_string_escapes_round_trip() {
        let resp = decode_response(
            "{\"type\":\"auth_message\",\"auth_message_type\":\"info\",\"auth_message\":\"caf\\u00e9 \\ud83e\\udd80 \\\"hi\\\"\"}"
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            resp,
            GreetdResponse::AuthMessage {
                kind: AuthMessageKind::Info,
                message: "café 🦀 \"hi\"".into()
            }
        );
        assert!(decode_response(br#"{"type":"success","x":"\ud800"}"#).is_err());
    }

    #[test]
    fn secret_answer_editing_and_wipe() {
        let mut s = SecretAnswer::new();
        for ch in "päss🦀".chars() {
            assert!(s.push(ch));
        }
        assert_eq!(s.char_len(), 5);
        assert!(s.backspace()); // removes the crab scalar
        assert_eq!(s.char_len(), 4);
        assert!(!s.push('\n'), "control chars refused");
        s.clear();
        assert!(s.is_empty());
        assert!(!s.backspace());
    }

    #[cfg(unix)]
    #[test]
    fn hostile_peer_and_forged_transitions_fail_closed() {
        // mark_starting cannot forge post-auth state.
        let mut conv = GreetdConversation::new();
        assert!(!conv.mark_starting());
        assert_eq!(conv.state(), ConversationState::Idle);
        assert!(conv.on_response(GreetdResponse::Success).is_err());
        // Undefined fields, missing message, escape/bidi text,
        // and non-identifier error types are protocol errors.
        for bad in [
            r#"{"type":"success","auth_message":"x"}"#,
            r#"{"type":"auth_message","auth_message_type":"secret"}"#,
            "{\"type\":\"auth_message\",\"auth_message_type\":\"secret\",\"auth_message\":\"\\u001b[2JPassword:\"}",
            "{\"type\":\"auth_message\",\"auth_message_type\":\"secret\",\"auth_message\":\"\\u202ePassword:\"}",
            r#"{"type":"error","error_type":"auth error!","description":"x"}"#,
            r#"{"type":"error","error_type":"auth_error"}"#,
        ] {
            assert!(decode_response(bad.as_bytes()).is_err(), "{bad}");
        }
        // Prompt cap: a peer prompting forever is cut off.
        let mut conv = GreetdConversation::new();
        conv.begin("user").unwrap();
        for _ in 0..MAX_PROMPTS {
            conv.on_response(GreetdResponse::AuthMessage {
                kind: AuthMessageKind::Info,
                message: "hi".into(),
            })
            .unwrap();
            conv.mark_answer_sent();
        }
        assert!(conv
            .on_response(GreetdResponse::AuthMessage {
                kind: AuthMessageKind::Info,
                message: "hi".into(),
            })
            .is_err());
        assert_eq!(conv.state(), ConversationState::Failed);
        // Second prompt without an answer is out of sequence.
        let mut conv = GreetdConversation::new();
        conv.begin("user").unwrap();
        conv.on_response(GreetdResponse::AuthMessage {
            kind: AuthMessageKind::Secret,
            message: "Password:".into(),
        })
        .unwrap();
        assert!(conv.on_response(GreetdResponse::Success).is_err());
        // Loader env, duplicate env, relative command, and
        // secret-bearing env values never reach the wire or errors.
        for (cmd, env) in [
            (vec!["relative".to_string()], vec![]),
            (
                vec!["/bin/sh".to_string()],
                vec!["LD_PRELOAD=/tmp/x.so".to_string()],
            ),
            (
                vec!["/bin/sh".to_string()],
                vec!["A=1".to_string(), "A=2".to_string()],
            ),
            (vec!["/bin/sh".to_string()], vec!["TOKEN".to_string()]),
        ] {
            let err = validate_start(&cmd, &env).unwrap_err().to_string();
            assert!(
                !err.contains("TOKEN") && !err.contains("LD_PRELOAD"),
                "{err}"
            );
        }
        assert!(validate_username("-root").is_err());
        assert!(validate_username("a b").is_err());
        assert!(validate_username("user\u{202e}").is_err());
        // Truncation/mutation fuzz: decoder never panics.
        let good =
            br#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password: "}"#;
        for cut in 0..good.len() {
            let _ = decode_response(&good[..cut]);
        }
        for i in 0..good.len() {
            for byte in [0u8, b'"', b'\\', 0xff] {
                let mut mutated = good.to_vec();
                mutated[i] = byte;
                let _ = decode_response(&mutated);
            }
        }
    }

    #[test]
    fn desynced_conversation_cannot_restart_or_answer() {
        // Protocol failure desyncs the stream: begin() must
        // refuse reuse (a stale queued success could otherwise
        // authenticate the next username without PAM).
        let mut conv = GreetdConversation::new();
        conv.begin("user").unwrap();
        conv.on_response(GreetdResponse::AuthMessage {
            kind: AuthMessageKind::Secret,
            message: "Password:".into(),
        })
        .unwrap();
        assert!(conv.on_response(GreetdResponse::Success).is_err());
        assert_eq!(conv.state(), ConversationState::Failed);
        assert!(conv.begin("user").is_err(), "Failed must not restart");

        // An invalid visible answer is refused by check_answer
        // with the prompt still outstanding, not consumed.
        let mut conv = GreetdConversation::new();
        conv.begin("user").unwrap();
        conv.on_response(GreetdResponse::AuthMessage {
            kind: AuthMessageKind::Visible,
            message: "Username:".into(),
        })
        .unwrap();
        for bad in ["x".repeat(MAX_ANSWER + 1), "a\u{202e}b".to_string()] {
            assert!(conv.check_answer(&AuthAnswer::Visible(bad)).is_err());
            assert_eq!(
                conv.state(),
                ConversationState::Authenticating {
                    pending: Some(AuthMessageKind::Visible)
                }
            );
        }
        assert!(conv
            .check_answer(&AuthAnswer::Visible("user".into()))
            .is_ok());

        // Individually-legal cmd/env entries whose total frame
        // exceeds the payload cap are refused up front.
        let cmd: Vec<String> = std::iter::once("/bin/sh".to_string())
            .chain((0..63).map(|_| "a".repeat(4096)))
            .collect();
        assert!(validate_start(&cmd, &[]).is_err());

        // Duplicate-field errors do not echo peer-controlled keys.
        let key = "k".repeat(10_000);
        let payload = format!("{{\"{key}\":\"1\",\"{key}\":\"2\"}}");
        let err = decode_response(payload.as_bytes()).unwrap_err().to_string();
        assert!(err.len() < 200 && !err.contains(&key), "{err}");

        // Backspace wipes the popped bytes from spare capacity.
        let mut secret = SecretAnswer::new();
        for ch in "hunter2".chars() {
            assert!(secret.push(ch));
        }
        assert!(secret.backspace());
        assert!(secret
            .bytes
            .spare_capacity_mut()
            .iter()
            .all(|slot| unsafe { *slot.as_ptr() } == 0));
    }

    #[cfg(unix)]
    #[test]
    fn cancel_transport_failure_marks_failed_not_cancelled() {
        // Peer answers the prompt, then the stream ends: the
        // cancel reply is never consumed, so the conversation
        // is desynced (Failed), not cleanly Cancelled.
        let mut c = scripted(&[
            r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password:"}"#,
        ]);
        c.create_session("roshan").unwrap();
        assert!(c.cancel_session().is_err());
        assert_eq!(c.state(), ConversationState::Failed);
        assert!(c.create_session("roshan").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_socketpair_round_trip() {
        use std::os::unix::net::UnixStream;
        let (client, mut server) = UnixStream::pair().unwrap();
        let peer = std::thread::spawn(move || {
            let mut prefix = [0u8; 4];
            server.read_exact(&mut prefix).unwrap();
            let len = u32::from_ne_bytes(prefix) as usize;
            let mut payload = vec![0u8; len];
            server.read_exact(&mut payload).unwrap();
            assert_eq!(
                String::from_utf8(payload).unwrap(),
                r#"{"type":"create_session","username":"roshan"}"#
            );
            server.write_all(&frame(r#"{"type":"success"}"#)).unwrap();
        });
        let mut c = GreetdClient::new(client);
        assert_eq!(
            c.create_session("roshan").unwrap(),
            ConversationEvent::Authenticated
        );
        peer.join().unwrap();
    }

    #[test]
    fn proof5_start_session_rejects_parent_cmd_and_identity_env() {
        let mut conv = GreetdConversation::new();
        conv.begin("roshan").unwrap();
        conv.on_response(GreetdResponse::Success).unwrap();
        assert!(conv
            .check_start(&["/usr/bin/../bin/sh".into()], &[])
            .is_err());
        for env in [
            "PATH=/tmp/evil",
            "HOME=/tmp/evil",
            "USER=root",
            "SHELL=/tmp/sh",
            "GREETD_SOCK=/tmp/x",
        ] {
            assert!(
                conv.check_start(&["/usr/bin/crabby-shell".into()], &[env.into()])
                    .is_err(),
                "identity/loader env {env} refused"
            );
        }
        assert!(conv
            .check_start(
                &["/usr/bin/crabby-shell".into()],
                &["LANG=en_US.UTF-8".into(), "XDG_SESSION_TYPE=wayland".into()]
            )
            .is_ok());
    }

    #[test]
    fn auth_depth_cancel_after_auth_failure_sends_nothing() {
        let mut c = scripted(&[
            r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password:"}"#,
            r#"{"type":"error","error_type":"auth_error","description":"Authentication failure"}"#,
        ]);
        c.create_session("alice").unwrap();
        let mut secret = SecretAnswer::new();
        assert!(secret.push('x'));
        assert!(matches!(
            c.post_answer(AuthAnswer::Secret(secret)).unwrap(),
            ConversationEvent::AuthFailed { .. }
        ));
        assert_eq!(c.username(), None);
        // No live session at greetd: cancel is a local no-op
        // and must not put a cancel frame on the wire (its
        // reply would desync the next attempt).
        assert_eq!(c.cancel_session().unwrap(), ConversationEvent::Cancelled);
        assert_eq!(requests(&c).len(), 2);
    }

    #[test]
    fn auth_depth_encode_failure_fails_closed() {
        // State advanced by begin(), then encode refuses:
        // the conversation must land in Failed, not wedged
        // mid-transition where a later response could be
        // read as the answer to a request never sent.
        let mut c = scripted(&[]);
        c.conversation.begin("alice").unwrap();
        assert!(c
            .roundtrip(GreetdRequest::CreateSession {
                username: "bad user".into(),
            })
            .is_err());
        assert_eq!(c.state(), ConversationState::Failed);
        assert_eq!(c.username(), None);
        assert!(requests(&c).is_empty());
    }
}

#[cfg(test)]
mod auth_depth_tests {
    use super::*;

    #[test]
    fn auth_depth_visible_secret_prompt_terms_refused() {
        // A visible prompt naming a secret would echo the
        // credential on screen; a secret prompt naming the
        // account would mask the identity being verified.
        for bad in [
            r#"{"type":"auth_message","auth_message_type":"visible","auth_message":"Passcode:"}"#,
            r#"{"type":"auth_message","auth_message_type":"visible","auth_message":"Verification code:"}"#,
            r#"{"type":"auth_message","auth_message_type":"visible","auth_message":"Enter your pass phrase:"}"#,
            r#"{"type":"auth_message","auth_message_type":"visible","auth_message":"TOTP:"}"#,
            r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"User ID:"}"#,
            r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Email address:"}"#,
            r#"{"type":"auth_message","auth_message_type":"visible","auth_message":"Enter credential:"}"#,
            r#"{"type":"auth_message","auth_message_type":"visible","auth_message":"Passwort:"}"#,
            r#"{"type":"auth_message","auth_message_type":"visible","auth_message":"pass-phrase:"}"#,
            "{\"type\":\"auth_message\",\"auth_message_type\":\"visible\",\"auth_message\":\"P\u{430}ssword:\"}",
            r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"login:"}"#,
        ] {
            assert!(decode_response(bad.as_bytes()).is_err(), "{bad}");
        }
        // Pins: matched kinds still pass.
        for good in [
            r#"{"type":"auth_message","auth_message_type":"visible","auth_message":"Username:"}"#,
            r#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password:"}"#,
            r#"{"type":"auth_message","auth_message_type":"info","auth_message":"Password expires soon"}"#,
        ] {
            assert!(decode_response(good.as_bytes()).is_ok(), "{good}");
        }
    }

    #[test]
    fn remy_2589_prompt_classification_generative() {
        // Secret neighbours a finite list missed: passkey /
        // code / key compounds and foreign credential words
        // refuse as visible prompts.
        for prompt in [
            "Passkey:",
            "Private key:",
            "API key:",
            "Auth code:",
            "Recovery code:",
            "Backup code:",
            "Verification:",
            "Unlock code:",
            "Enter your code:",
            "Contraseña:",
            "Wachtwoord:",
            "Senha:",
            "Mot de passe:",
            "Parola:",
            "Şifre:",
            "Hasło:",
            // Normalisation by category, not a homoglyph table:
            // fullwidth, mathematical bold, format-spliced,
            // accented, leet, and unlisted-kin spellings.
            "\u{ff50}\u{ff41}\u{ff53}\u{ff53}\u{ff57}\u{ff4f}\u{ff52}\u{ff44}:",
            "\u{1d429}\u{1d41a}\u{1d42c}\u{1d42c}\u{1d430}\u{1d428}\u{1d42b}\u{1d41d}:",
            "pass\u{200b}word:",
            "p\u{e1}ssword:",
            "p4ssword:",
            "passwor\u{501}:",
        ] {
            assert!(prompt_secret_terms(prompt), "secret: {prompt}");
            let wire = format!(
                "{{\"type\":\"auth_message\",\"auth_message_type\":\"visible\",\"auth_message\":{prompt:?}}}"
            );
            // ZWSP splice may already refuse as format spoof;
            // either way it never collects echoed.
            assert!(decode_response(wire.as_bytes()).is_err(), "{prompt}");
        }
        // Identity neighbours refuse as secret prompts and
        // bind as visible ones.
        for prompt in [
            "User:",
            "Account:",
            "Name:",
            "E-mail:",
            "Mail:",
            "Identity:",
            "Handle:",
            "User-name:",
            "Log-in:",
        ] {
            assert!(prompt_username_terms(prompt), "identity: {prompt}");
            let wire = format!(
                "{{\"type\":\"auth_message\",\"auth_message_type\":\"secret\",\"auth_message\":{prompt:?}}}"
            );
            assert!(decode_response(wire.as_bytes()).is_err(), "{prompt}");
        }
        // Benign neighbours stand: no identity, no secret.
        for prompt in ["Welcome", "Session:"] {
            assert!(!prompt_secret_terms(prompt), "{prompt}");
            assert!(!prompt_username_terms(prompt), "{prompt}");
            let wire = format!(
                "{{\"type\":\"auth_message\",\"auth_message_type\":\"visible\",\"auth_message\":{prompt:?}}}"
            );
            assert!(decode_response(wire.as_bytes()).is_ok(), "{prompt}");
        }
        // Matched kinds still pass.
        assert!(!prompt_username_terms("Password:"));
        assert!(prompt_secret_terms("Password:"));
    }

    #[test]
    fn remy_2589_prompt_classification_fail_closed() {
        // Both sinks for every residual class: a secret
        // prompt refuses visible (echoed) and passes secret
        // (masked); an identity prompt refuses secret
        // (masked) and passes visible (bound, below).
        let wire = |kind: &str, prompt: &str| {
            // JSON-escape by hand: Debug escaping is not JSON
            // for combining/format characters.
            let mut escaped = String::new();
            for c in prompt.chars() {
                match c {
                    '"' => escaped.push_str("\\\""),
                    '\\' => escaped.push_str("\\\\"),
                    c if (c as u32) < 0x20 => escaped.push_str(&format!("\\u{:04x}", c as u32)),
                    c => escaped.push(c),
                }
            }
            format!(
                "{{\"type\":\"auth_message\",\"auth_message_type\":\"{kind}\",\"auth_message\":\"{escaped}\"}}"
            )
        };
        for prompt in [
            // Plurals and prefix compounds (stem/segment
            // judgement, not list entries).
            "Tokens:",
            "Secrets:",
            "Codes:",
            "Keys:",
            "PINs:",
            "Codeword:",
            "Keyword:",
            "Keyphrase:",
            "Keypair:",
            "Pass:",
            "pwd:",
            "Mnemonic:",
            "Authentication:",
            "Two-factor:",
            "Security answer:",
            // Credential words outside the Latin vocabulary.
            "Lozinka:",
            "Пароль:",
            "Парола:",
            "Κωδικός:",
            "密码:",
            "パスワード:",
            "비밀번호:",
            "كلمة المرور:",
            "סיסמה:",
            // Fold-table kin: Latin Extended Additional,
            // Armenian confusable, small caps, parenthesised,
            // combining enclosing mark, symbol leet.
            "passwor\u{1e0d}:",
            "pa\u{1e63}sword:",
            "\u{1e57}assword:",
            "passw\u{585}rd:",
            "\u{1d18}\u{1d00}ssword:",
            "\u{24ab}\u{249c}\u{24ae}\u{24ae}\u{24b2}\u{24aa}\u{24ad}\u{249f}:",
            "p\u{20d0}assword:",
            "p@ssword:",
            "$ecret:",
            // Same-class neighbours beyond the listed set.
            "Passphrases:",
            "Credentials:",
            "Passcodes:",
            "Keystore:",
            "Codebase:",
            "Secretkey:",
            "Accesscode:",
            "Authorization:",
            "Geslo:",
            "Лозинка:",
            "Kata sandi:",
            "Mật khẩu:",
            "Clave:",
            "Schlüssel:",
            "API keys:",
            "Verification codes:",
            "p@ssw0rd:",
            "$3cret:",
            "P455w0rd:",
            // Squared / regional-indicator spellings.
            "\u{1f17f}\u{1f170}\u{1f182}\u{1f182}\u{1f186}\u{1f17e}\u{1f181}\u{1f173}:",
            "\u{1f1f5}\u{1f1e6}\u{1f1f8}\u{1f1f8}\u{1f1fc}\u{1f1f4}\u{1f1f7}\u{1f1e9}:",
            // Grammar around a secret still judges secret.
            "Enter your password:",
            "Current password:",
            "New password:",
            "Retype new password:",
            "Multi-factor authentication:",
            "Set password:",
        ] {
            assert!(prompt_secret_terms(prompt), "secret: {prompt}");
            assert!(
                decode_response(wire("visible", prompt).as_bytes()).is_err(),
                "visible secret must refuse: {prompt}"
            );
            assert!(
                decode_response(wire("secret", prompt).as_bytes()).is_ok(),
                "secret secret must pass: {prompt}"
            );
        }
        for prompt in [
            // Plurals and leet-spliced identity.
            "Users:",
            "Accounts:",
            "Names:",
            "Logins:",
            "E-mails:",
            "Log-1n:",
            // Identity words outside the listed vocabulary.
            "Benutzername:",
            "Nombre de usuario:",
            "Identifiant:",
            "Gebruikersnaam:",
            "Användarnamn:",
            "Логин:",
            "Surname:",
            "Nickname:",
            "Alias:",
            "Customer ID:",
            // Same-class neighbours.
            "Usernames:",
            "Handles:",
            "Aliases:",
            "L0g-1n:",
            "Us3rname:",
            "Пользователь:",
            "Käyttäjätunnus:",
            "Felhasználónév:",
            "Użytkownik:",
            "Kullanıcı adı:",
            "Please enter your username:",
            "Email address:",
            "User ID:",
            "Login as:",
            "Guest:",
            "Screen name:",
        ] {
            assert!(prompt_username_terms(prompt), "identity: {prompt}");
            assert!(
                decode_response(wire("secret", prompt).as_bytes()).is_err(),
                "secret identity must refuse: {prompt}"
            );
            assert!(
                decode_response(wire("visible", prompt).as_bytes()).is_ok(),
                "visible identity must pass: {prompt}"
            );
        }
        // Benign neighbours positively stand visible and
        // refuse secret (no secret named).
        for prompt in [
            "Welcome",
            "Session:",
            "Domain:",
            "Language:",
            "Session type:",
            "Desktop:",
            "Keyboard layout:",
        ] {
            assert!(!prompt_secret_terms(prompt), "{prompt}");
            assert!(!prompt_username_terms(prompt), "{prompt}");
            assert!(
                decode_response(wire("visible", prompt).as_bytes()).is_ok(),
                "visible benign must pass: {prompt}"
            );
            assert!(
                decode_response(wire("secret", prompt).as_bytes()).is_err(),
                "secret benign must refuse: {prompt}"
            );
        }
        // Unknown or mixed text fails closed on both answer
        // kinds; info collects no answer and stays open.
        for prompt in [
            "Flibberty:",
            // Suffix kin of code/key that do not segment
            // into known stems stay unknown, not benign.
            "Monkey:",
            "Barcode:",
            "Username password:",
            "Enter:",
            "Café:",
        ] {
            for kind in ["visible", "secret"] {
                assert!(
                    decode_response(wire(kind, prompt).as_bytes()).is_err(),
                    "{kind} unknown/mixed must refuse: {prompt}"
                );
            }
            assert!(
                decode_response(wire("info", prompt).as_bytes()).is_ok(),
                "info must pass: {prompt}"
            );
        }
        // Visible identity binds to the session username,
        // including a foreign identity prompt; mismatched
        // kinds constructed without the codec refuse too.
        let mut conv = GreetdConversation::new();
        conv.begin("alice").unwrap();
        conv.on_response(GreetdResponse::AuthMessage {
            kind: AuthMessageKind::Visible,
            message: "Benutzername:".into(),
        })
        .unwrap();
        assert!(conv
            .check_answer(&AuthAnswer::Visible("root".into()))
            .is_err());
        assert!(conv
            .check_answer(&AuthAnswer::Visible("alice".into()))
            .is_ok());
        for (kind, message) in [
            (AuthMessageKind::Visible, "Пароль:"),
            (AuthMessageKind::Secret, "Benutzername:"),
            (AuthMessageKind::Visible, "Flibberty:"),
        ] {
            let mut conv = GreetdConversation::new();
            conv.begin("alice").unwrap();
            assert!(conv
                .on_response(GreetdResponse::AuthMessage {
                    kind,
                    message: message.into(),
                })
                .is_err());
            assert_eq!(conv.state(), ConversationState::Failed);
        }
    }

    #[test]
    fn remy_2589_prompt_classification_symbol_number_sensitive() {
        let wire = |kind: &str, prompt: &str| {
            let mut escaped = String::new();
            for c in prompt.chars() {
                match c {
                    '"' => escaped.push_str("\\\""),
                    '\\' => escaped.push_str("\\\\"),
                    c if (c as u32) < 0x20 => escaped.push_str(&format!("\\u{:04x}", c as u32)),
                    c => escaped.push(c),
                }
            }
            format!(
                "{{\"type\":\"auth_message\",\"auth_message_type\":\"{kind}\",\"auth_message\":\"{escaped}\"}}"
            )
        };
        // Symbol/emoji/mask content is unknown, never dropped
        // behind a benign word: both answer kinds refuse,
        // info (collecting no answer) stays open.
        for prompt in [
            "Welcome \u{1f511}:",
            "Session \u{1f510}:",
            "Welcome \u{1f5dd}:",
            "Domain \u{26bf}:",
            "Session \u{2022}\u{2022}\u{2022}\u{2022}:",
            "\u{1f511}:",
            "Enter \u{1f511}:",
            // Same-class neighbours: mask/star/hash/currency/
            // braille/suit glyphs and a symbol splicing a word.
            "Welcome *:",
            "Welcome #:",
            "Welcome \u{25cf}:",
            "Welcome \u{2122}:",
            "Welcome \u{280f}:",
            "Welcome \u{2660}:",
            "Welcome $:",
            "Welcome \u{20ac}:",
            "pass\u{1f511}word:",
            "Welcome ...:",
            "Welcome ____:",
            "Welcome ---:",
            "Session . . .:",
        ] {
            for kind in ["visible", "secret"] {
                assert!(
                    decode_response(wire(kind, prompt).as_bytes()).is_err(),
                    "{kind} symbol content must refuse: {prompt}"
                );
            }
            assert!(
                decode_response(wire("info", prompt).as_bytes()).is_ok(),
                "info must pass: {prompt}"
            );
        }
        // Mask/blank content spelled with separator-class
        // glyphs judges by category: any dot/underscore/dash
        // cluster past a single structural mark — short,
        // spaced, mixed, interspersed with other structural
        // marks, or a multi-dot glyph — refuses both answer
        // kinds behind a benign (or secret) word; info stays
        // open. Compatibility/small/fullwidth spellings of
        // the same blank judge the same as their ASCII twins.
        for prompt in [
            "Welcome \u{2026}:",
            "Welcome \u{2025}:",
            "Welcome \u{2024}\u{2024}\u{2024}:",
            "Welcome \u{2024}\u{2024}:",
            "Welcome \u{ff3f}\u{ff3f}\u{ff3f}\u{ff3f}:",
            "Welcome \u{ff0e}\u{ff0e}\u{ff0e}:",
            "Welcome \u{ff0d}\u{ff0d}\u{ff0d}:",
            "Welcome \u{fe63}\u{fe63}\u{fe63}:",
            "Welcome \u{2010}\u{2010}:",
            "Welcome \u{2011}\u{2011}:",
            "Welcome \u{2012}\u{2012}:",
            "Welcome \u{2013}\u{2013}:",
            "Welcome \u{2014}\u{2014}:",
            "Welcome \u{2015}\u{2015}:",
            "Welcome \u{3030}\u{3030}\u{3030}:",
            "Welcome \u{3002}\u{3002}\u{3002}:",
            "Welcome \u{fe52}\u{fe52}\u{fe52}:",
            "Welcome ..:",
            "Welcome __:",
            "Welcome --:",
            "Welcome _ _:",
            "Welcome . .:",
            "Welcome - -:",
            "Welcome .-_:",
            "Welcome .-:",
            "Welcome -.:",
            "Welcome _-:",
            "Welcome ._:",
            // Mixed spellings and clusters interspersed with
            // other structural marks or a splice mark.
            "Welcome .\u{ff0e}:",
            "Welcome -\u{2013}:",
            "Welcome _\u{ff3f}:",
            "Welcome \u{ff0e} \u{ff0e}:",
            "Welcome .:. :",
            "Welcome -:-:",
            "Welcome .,.:",
            "Welcome . , .:",
            "Welcome .\u{301}.:",
            "Welcome \u{2027}\u{2027}:",
            "Welcome \u{3003}\u{3003}:",
            "Welcome \u{ff61}\u{ff61}:",
            "Welcome \u{3030}-:",
            ".. Welcome:",
            "Password \u{2026}:",
            "Password ..:",
        ] {
            for kind in ["visible", "secret"] {
                assert!(
                    decode_response(wire(kind, prompt).as_bytes()).is_err(),
                    "{kind} mask content must refuse: {prompt}"
                );
            }
            assert!(
                decode_response(wire("info", prompt).as_bytes()).is_ok(),
                "info must pass: {prompt}"
            );
        }
        // Format/control content judges by category before
        // any whitespace or dash branch, so the constructed
        // on_response sink agrees with the wire on both
        // answer kinds: every White_Space spelling outside
        // space/tab/LF, the line/paragraph separators, the
        // control-whitespace kin, and the soft hyphen refuse
        // single and doubled, between words, trailing, and
        // splicing the secret word. The wire refuses info
        // too (peer-text judgement, stricter); constructed
        // info stays open, collecting no answer.
        for cp in [
            0x00a0u32, 0x00ad, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006,
            0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0x000b, 0x000c,
            0x000d, 0x0085,
        ] {
            let c = char::from_u32(cp).unwrap();
            for prompt in [
                format!("Welcome{c}session:"),
                format!("Welcome session{c}:"),
                format!("Welcome{c}{c}session:"),
                format!("Password{c}:"),
                format!("pass{c}word:"),
            ] {
                for kind in ["visible", "secret", "info"] {
                    assert!(
                        decode_response(wire(kind, &prompt).as_bytes()).is_err(),
                        "{kind} format/control U+{cp:04X} must refuse on wire: {prompt:?}"
                    );
                }
                for kind in [AuthMessageKind::Visible, AuthMessageKind::Secret] {
                    let mut conv = GreetdConversation::new();
                    conv.begin("alice").unwrap();
                    assert!(
                        conv.on_response(GreetdResponse::AuthMessage {
                            kind,
                            message: prompt.clone(),
                        })
                        .is_err(),
                        "{kind:?} format/control U+{cp:04X} must refuse: {prompt:?}"
                    );
                }
                let mut conv = GreetdConversation::new();
                conv.begin("alice").unwrap();
                assert!(
                    conv.on_response(GreetdResponse::AuthMessage {
                        kind: AuthMessageKind::Info,
                        message: prompt.clone(),
                    })
                    .is_ok(),
                    "constructed info U+{cp:04X} stays open: {prompt:?}"
                );
            }
        }
        // Space, tab, and LF are the whitespace spellings
        // that stand, on both sinks.
        for prompt in ["Welcome session:", "Welcome\tsession:", "Welcome\nsession:"] {
            assert!(
                decode_response(wire("visible", prompt).as_bytes()).is_ok(),
                "visible space/tab/LF must pass: {prompt:?}"
            );
            let mut conv = GreetdConversation::new();
            conv.begin("alice").unwrap();
            assert!(
                conv.on_response(GreetdResponse::AuthMessage {
                    kind: AuthMessageKind::Visible,
                    message: prompt.into(),
                })
                .is_ok(),
                "constructed visible space/tab/LF must pass: {prompt:?}"
            );
        }
        for prompt in ["Password:", "Password\t:", "Password\n:"] {
            assert!(
                decode_response(wire("secret", prompt).as_bytes()).is_ok(),
                "secret space/tab/LF must pass: {prompt:?}"
            );
            let mut conv = GreetdConversation::new();
            conv.begin("alice").unwrap();
            assert!(
                conv.on_response(GreetdResponse::AuthMessage {
                    kind: AuthMessageKind::Secret,
                    message: prompt.into(),
                })
                .is_ok(),
                "constructed secret space/tab/LF must pass: {prompt:?}"
            );
        }
        // Splice marks judge by attachment: a combining mark
        // with no word attached — standalone behind a benign
        // or secret word, or preposed before one — is unknown
        // content, covering the combining low line/overline/
        // dot and Hebrew maqaf blank spellings without
        // enumerating them. Both answer kinds refuse on the
        // wire and on the constructed on_response path; info
        // stays open.
        for prompt in [
            "Welcome \u{332}\u{332}:",
            "Welcome \u{332}\u{332}\u{332}\u{332}:",
            "Welcome \u{333}\u{333}:",
            "Welcome \u{304}\u{304}:",
            "Welcome \u{305}\u{305}:",
            "Welcome \u{307}\u{307}\u{307}:",
            "Welcome \u{323}\u{323}\u{323}:",
            "Welcome \u{5be}\u{5be}:",
            "Welcome \u{5be}\u{5be}\u{5be}\u{5be}:",
            "Welcome\u{5be}\u{5be}:",
            "Password \u{332}\u{332}:",
            "Password \u{5be}\u{5be}:",
            "Welcome \u{301}:",
            "Welcome \u{301}\u{301}:",
            "\u{301}Welcome:",
            "\u{301}\u{301}Welcome:",
            "Welcome \u{301}session:",
            "Welcome, \u{301}:",
            "\u{332}\u{332}Welcome:",
            "\u{5be}\u{5be}Welcome:",
        ] {
            for kind in ["visible", "secret"] {
                assert!(
                    decode_response(wire(kind, prompt).as_bytes()).is_err(),
                    "{kind} standalone splice mark must refuse: {prompt}"
                );
            }
            assert!(
                decode_response(wire("info", prompt).as_bytes()).is_ok(),
                "info must pass: {prompt}"
            );
            for kind in [AuthMessageKind::Visible, AuthMessageKind::Secret] {
                let mut conv = GreetdConversation::new();
                conv.begin("alice").unwrap();
                assert!(
                    conv.on_response(GreetdResponse::AuthMessage {
                        kind,
                        message: prompt.into(),
                    })
                    .is_err(),
                    "{kind:?} standalone splice mark must refuse: {prompt}"
                );
            }
        }
        // Format marks refuse by classification on the
        // constructed path too, not only by wire peer-text
        // refusal (which refuses every kind, stricter): a
        // zero-width/bidi/variation/tag mark splicing,
        // trailing, or standing behind a word never collects
        // an answer of either kind.
        for prompt in [
            "Welcome \u{200b}:",
            "Welcome\u{200b}:",
            "welco\u{200b}me:",
            "pass\u{200b}word:",
            "Welcome \u{202e}:",
            "welco\u{202e}me:",
            "Welcome\u{fe0f}:",
            "Welcome \u{e0061}:",
            "\u{feff}Welcome:",
            "Welcome \u{2060}:",
            "Password \u{200d}:",
        ] {
            for kind in ["visible", "secret", "info"] {
                assert!(
                    decode_response(wire(kind, prompt).as_bytes()).is_err(),
                    "{kind} format mark must refuse on wire: {prompt}"
                );
            }
            for kind in [AuthMessageKind::Visible, AuthMessageKind::Secret] {
                let mut conv = GreetdConversation::new();
                conv.begin("alice").unwrap();
                assert!(
                    conv.on_response(GreetdResponse::AuthMessage {
                        kind,
                        message: prompt.into(),
                    })
                    .is_err(),
                    "{kind:?} format mark must refuse: {prompt}"
                );
            }
        }
        // Repeated/empty separator clusters outside the
        // dot/dash/underscore classes judge by category: a
        // separator class repeated in a cluster (spaced,
        // mixed spellings, interspersed with other marks) or
        // an empty bracket/quote pair is a blank field
        // spelled with separator glyphs. Both answer kinds
        // refuse on the wire and constructed; info stays
        // open.
        for prompt in [
            "Welcome ,,:",
            "Welcome :::",
            "Welcome ;;:",
            "Welcome ??:",
            "Welcome !!:",
            "Welcome //:",
            "Welcome \\\\:",
            "Welcome '':",
            "Welcome \"\":",
            "Welcome , ,:",
            "Welcome : ::",
            "Welcome ? ?:",
            "Welcome / /:",
            "Welcome ' ':",
            "Welcome \" \":",
            "Welcome /\\:",
            "Welcome \\/:",
            "Welcome ,.,:",
            "Welcome :;::",
            "Welcome ?!?:",
            "Welcome ():",
            "Welcome []:",
            "Welcome {}:",
            "Welcome ( ):",
            "Welcome [ ]:",
            "Welcome { }:",
            "Welcome ([]):",
            "Welcome ([ ]):",
            "Welcome (''):",
            "Welcome (\" \"):",
            "Welcome ((session)):",
            "Welcome [[1]]:",
            "Welcome )(:",
            "Welcome ][:",
            "Password \"\":",
            "Password '':",
            "Password //:",
            "Password / /:",
            // Small/fullwidth/ideographic/Arabic/danda
            // spellings of the same clusters, repeated and
            // in mixed spelling with their ASCII twins.
            "Welcome \u{fe50}\u{fe50}:",
            "Welcome \u{fe51}\u{fe51}:",
            "Welcome \u{fe54}\u{fe54}:",
            "Welcome \u{fe55}\u{fe55}:",
            "Welcome \u{fe56}\u{fe56}:",
            "Welcome \u{fe57}\u{fe57}:",
            "Welcome \u{fe59}\u{fe5a}:",
            "Welcome \u{fe5b}\u{fe5c}:",
            "Welcome \u{fe68}\u{fe68}:",
            "Welcome \u{ff01}\u{ff01}:",
            "Welcome \u{ff0c}\u{ff0c}:",
            "Welcome \u{ff0f}\u{ff0f}:",
            "Welcome \u{ff1a}\u{ff1a}:",
            "Welcome \u{ff1b}\u{ff1b}:",
            "Welcome \u{ff1f}\u{ff1f}:",
            "Welcome \u{ff64}\u{ff64}:",
            "Welcome \u{3001}\u{3001}:",
            "Welcome \u{2044}\u{2044}:",
            "Welcome \u{60c}\u{60c}:",
            "Welcome \u{61b}\u{61b}:",
            "Welcome \u{964}\u{964}:",
            "Welcome \u{965}:",
            "Welcome \u{55d}\u{55d}:",
            "Welcome ,\u{ff0c}:",
            "Welcome :\u{ff1a}:",
            "Welcome ;\u{61b}:",
            "Welcome ?\u{ff1f}:",
            "Welcome !\u{ff01}:",
            "Welcome /\u{ff0f}:",
            "Welcome ,\u{3001}:",
            "Welcome \u{fe50},:",
            // Angle/curly/CJK quote and bracket empty pairs.
            "Welcome \u{ab}\u{bb}:",
            "Welcome \u{2039}\u{203a}:",
            "Welcome \u{201c}\u{201d}:",
            "Welcome \u{2018}\u{2019}:",
            "Welcome \u{300c}\u{300d}:",
            "Welcome \u{300e}\u{300f}:",
            "Welcome \u{3010}\u{3011}:",
            "Welcome \u{3014}\u{3015}:",
            "Welcome \u{3008}\u{3009}:",
            "Welcome \u{300a}\u{300b}:",
            "Welcome \u{3016}\u{3017}:",
            "Welcome \u{3018}\u{3019}:",
            "Welcome \u{301a}\u{301b}:",
            "Welcome \u{ff08}\u{ff09}:",
            "Welcome \u{ff3b}\u{ff3d}:",
            "Welcome \u{ff5b}\u{ff5d}:",
            "Welcome \u{ff5f}\u{ff60}:",
            "Welcome \u{301d}\u{301e}:",
            "Welcome \u{ab} \u{bb}:",
            "Welcome \u{201c} \u{201d}:",
            "Welcome \u{201c}\u{201c}session\u{201d}\u{201d}:",
            "Welcome \u{bb}\u{ab}:",
            "Welcome .\u{964}:",
            "Welcome :\u{5c3}:",
            "Welcome /\u{5c0}:",
            "Welcome (\u{fe5a}:",
            "Welcome (\u{ff08}session\u{ff09}):",
        ] {
            for kind in ["visible", "secret"] {
                assert!(
                    decode_response(wire(kind, prompt).as_bytes()).is_err(),
                    "{kind} separator cluster must refuse: {prompt}"
                );
            }
            assert!(
                decode_response(wire("info", prompt).as_bytes()).is_ok(),
                "info must pass: {prompt}"
            );
            for kind in [AuthMessageKind::Visible, AuthMessageKind::Secret] {
                let mut conv = GreetdConversation::new();
                conv.begin("alice").unwrap();
                assert!(
                    conv.on_response(GreetdResponse::AuthMessage {
                        kind,
                        message: prompt.into(),
                    })
                    .is_err(),
                    "{kind:?} separator cluster must refuse: {prompt}"
                );
            }
        }
        // Blank/symbol content through the remaining
        // branches judges the same: the wave dash is a dash
        // spelling in the mask cluster; a distinct-class
        // separator salad accumulates past the structural
        // bound; an empty symmetric-quote pair is not
        // parity-shielded by a possessive apostrophe or a
        // just-closed quote; mask-class combining spellings
        // glued to a word weigh like their spacing twins and
        // enclosing/symbol combining marks are symbol
        // content glued. Both answer kinds refuse on the
        // wire and constructed; info stays open.
        for prompt in [
            "Welcome \u{301c}\u{301c}:",
            "Welcome \u{301c}\u{301c}\u{301c}\u{301c}:",
            "Welcome \u{301c} \u{301c}:",
            "Welcome \u{301c}-:",
            "Welcome \u{301c}.:",
            "Welcome \u{301c}\u{3030}:",
            "Password \u{301c}\u{301c}:",
            "Welcome ,;?!/:",
            "Welcome ,;?!/\u{55b}:",
            "Welcome .,;?!/:",
            "Welcome ,;?!/: '\"",
            "Welcome ,;?!/: '",
            "Welcome ,;?!/: \"",
            "Welcome ,;?!:",
            "Password ,;?!/:",
            "Welcome session's '':",
            "Welcome user's '':",
            "Welcome session's ' ':",
            "Welcome users' \"\":",
            "Password session's '':",
            "Welcome \"session \"\":",
            "Welcome \"session \" \":",
            "Welcome 'session '':",
            "Password \"required \"\":",
            "Welcome\u{332}\u{332}:",
            "Welcome\u{332}\u{332}\u{332}\u{332}:",
            "Welcome\u{304}\u{304}:",
            "Welcome\u{305}\u{305}:",
            "Welcome\u{323}\u{323}\u{323}:",
            "Welcome\u{307}\u{307}:",
            "welco\u{332}\u{332}me:",
            "Welcome\u{333}:",
            "Welcome\u{33f}:",
            "Password\u{332}\u{332}:",
            "Welcome\u{20dd}:",
            "Welcome\u{20de}\u{20de}:",
            "Welcome\u{20e3}:",
            "Welcome\u{20e3}\u{20e3}:",
            "Welcome\u{20df}:",
            "Welcome\u{20e0}:",
            "Welcome\u{20e2}:",
            "Welcome\u{20e4}:",
            "Password\u{20e3}:",
            "Password\u{20dd}:",
        ] {
            for kind in ["visible", "secret"] {
                assert!(
                    decode_response(wire(kind, prompt).as_bytes()).is_err(),
                    "{kind} residual blank/symbol content must refuse: {prompt}"
                );
            }
            assert!(
                decode_response(wire("info", prompt).as_bytes()).is_ok(),
                "info must pass: {prompt}"
            );
            for kind in [AuthMessageKind::Visible, AuthMessageKind::Secret] {
                let mut conv = GreetdConversation::new();
                conv.begin("alice").unwrap();
                assert!(
                    conv.on_response(GreetdResponse::AuthMessage {
                        kind,
                        message: prompt.into(),
                    })
                    .is_err(),
                    "{kind:?} residual blank/symbol content must refuse: {prompt}"
                );
            }
        }
        // The cluster total judges every category: pair
        // glyphs and closing quotes accumulate with the
        // separator salad past the single matched-completion
        // allowance, and glued combining kin judge by
        // category (line/dot/equals/double-line/conjoining
        // mask spellings, dot/ring/bridge/deletion symbol
        // spellings, unbounded stacking past a diacritic
        // spelling). Both answer kinds refuse on the wire
        // and constructed; info stays open.
        for prompt in [
            "Welcome ,;?):",
            "Password ,;?):",
            "Welcome ,;?(",
            "Welcome ,;?[",
            "Welcome ,;?{",
            "Welcome ,;?\u{3009}:",
            "Welcome , ; ? ) :",
            "Welcome \"session\" ,;?):",
            "Welcome \"'session'\" ,;?",
            "Welcome '\"session\"' ,;?",
            "Welcome ([session]) ,;?",
            "Password ([required]) ,;?",
            "Welcome ([{\u{3008}session\u{3009}}]) ,;?",
            "Welcome \u{2018}\u{201c}session\u{201d}\u{2019} ,;?",
            "Welcome ([session])?!:",
            "Welcome ([{session}]) ,;:",
            "Welcome ([,;?",
            "Welcome (\"session\") ,;?:",
            "Welcome \"session\" ,;?]:",
            "Welcome\u{320}\u{320}:",
            "Welcome\u{320}\u{320}\u{320}\u{320}:",
            "welco\u{320}\u{320}me:",
            "Password\u{320}\u{320}:",
            "Welcome\u{329}\u{329}:",
            "Welcome\u{30d}\u{30d}:",
            "Welcome\u{30e}:",
            "Welcome\u{347}:",
            "Welcome\u{347}\u{347}:",
            "Welcome\u{347}\u{332}:",
            "Password\u{347}:",
            "Welcome\u{348}:",
            "Welcome\u{358}\u{358}\u{358}:",
            "Welcome\u{358}\u{358}:",
            "Welcome\u{35e}:",
            "Welcome\u{35f}:",
            "Welcome\u{fe26}\u{fe26}:",
            "Password\u{fe26}\u{fe26}:",
            "Welcome\u{fe2d}\u{fe2d}:",
            "Welcome\u{fe24}\u{fe25}:",
            "Welcome\u{fe2b}\u{fe2c}:",
            "Welcome\u{fe2e}\u{fe2f}:",
            "Welcome\u{483}\u{483}:",
            "Welcome\u{487}\u{487}:",
            "Welcome\u{1df8}\u{1df8}:",
            "Welcome\u{1dfa}\u{1dfa}:",
            "Welcome\u{1ab6}\u{1ab6}:",
            "Welcome\u{1dc4}\u{1dc4}:",
            "Welcome\u{1dc3}\u{1dc3}:",
            "Welcome\u{302f}:",
            "Welcome\u{302e}\u{302e}:",
            "Welcome\u{1dfd}:",
            "Welcome\u{34c}:",
            "Welcome\u{20db}:",
            "Welcome\u{20db}.:",
            "Password\u{20db}:",
            "Welcome\u{20dc}:",
            "Welcome\u{20d9}:",
            "Welcome\u{20da}:",
            "Password\u{20d9}:",
            "Welcome\u{20e9}:",
            "Welcome\u{1dfb}:",
            "Welcome\u{32a}:",
            "Welcome\u{346}:",
            "Welcome\u{33a}:",
            "Welcome\u{1df9}:",
            "Welcome\u{33b}:",
            "Welcome\u{33d}:",
            "Welcome\u{353}:",
            "Welcome\u{359}:",
            "Welcome\u{31f}:",
            "Welcome\u{1ac8}:",
            "Welcome\u{1aca}:",
            "Welcome\u{1ab2}:",
            "Welcome\u{1ab4}:",
            "Welcome\u{1ab5}:",
            "Welcome\u{1abb}:",
            "Welcome\u{1abe}:",
            "Welcome\u{1ac5}:",
            "Welcome\u{1ac6}:",
            "Welcome\u{20ea}:",
            "welcome\u{301}\u{301}\u{301}\u{301}:",
            "welcome\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}:",
            "welcome\u{301}\u{300}\u{302}\u{303}\u{308}\u{30a}:",
            "welco\u{301}\u{301}\u{301}\u{301}me:",
            "welcome\u{363}\u{364}\u{365}\u{366}:",
            "Password\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}:",
        ] {
            for kind in ["visible", "secret"] {
                assert!(
                    decode_response(wire(kind, prompt).as_bytes()).is_err(),
                    "{kind} cluster/combining kin must refuse: {prompt}"
                );
            }
            assert!(
                decode_response(wire("info", prompt).as_bytes()).is_ok(),
                "info must pass: {prompt}"
            );
            for kind in [AuthMessageKind::Visible, AuthMessageKind::Secret] {
                let mut conv = GreetdConversation::new();
                conv.begin("alice").unwrap();
                assert!(
                    conv.on_response(GreetdResponse::AuthMessage {
                        kind,
                        message: prompt.into(),
                    })
                    .is_err(),
                    "{kind:?} cluster/combining kin must refuse: {prompt}"
                );
            }
        }
        // An empty single-quote pair glued to a word is not
        // shielded by possessive parity, in any single-quote
        // spelling or mixed spellings, spaced or glued, and
        // a stray quote after a completed quote of either
        // kind must close over a word: both answer kinds
        // refuse on the wire and constructed; info stays
        // open. Ordinary possessives and a quoted word after
        // a possessive stand (benign list below).
        for prompt in [
            "Welcome session'':",
            "Password required'':",
            "Welcome users'':",
            "Welcome 2'':",
            "Welcome session\u{ff07}\u{ff07}:",
            "Welcome session\u{55a}\u{55a}:",
            "Welcome session'\u{ff07}:",
            "Welcome session\u{ff07}':",
            "Welcome session' ':",
            "Welcome \"session'':",
            "Welcome users' \":",
            "Welcome \"session\" ':",
            "Welcome 'session' \":",
            "Password required' ':",
        ] {
            for kind in ["visible", "secret"] {
                assert!(
                    decode_response(wire(kind, prompt).as_bytes()).is_err(),
                    "{kind} empty single-quote pair must refuse: {prompt}"
                );
            }
            assert!(
                decode_response(wire("info", prompt).as_bytes()).is_ok(),
                "info must pass: {prompt}"
            );
            for kind in [AuthMessageKind::Visible, AuthMessageKind::Secret] {
                let mut conv = GreetdConversation::new();
                conv.begin("alice").unwrap();
                assert!(
                    conv.on_response(GreetdResponse::AuthMessage {
                        kind,
                        message: prompt.into(),
                    })
                    .is_err(),
                    "{kind:?} empty single-quote pair must refuse: {prompt}"
                );
            }
        }
        for prompt in ["Welcome users' \"session\":", "Welcome users' 'session':"] {
            assert!(
                decode_response(wire("visible", prompt).as_bytes()).is_ok(),
                "visible quoted word after possessive must pass: {prompt}"
            );
            assert!(
                decode_response(wire("secret", prompt).as_bytes()).is_err(),
                "secret quoted word after possessive must refuse: {prompt}"
            );
        }
        // Dangling quote/pair glyphs judge across kinds and
        // categories in one cluster, not per kind: a
        // cross-kind empty pair, a possessive or curly quote
        // beside a dangling glyph of another category, a
        // quote-plus-pair dangling pair, and a dangling glyph
        // beside a quote/pair completed in that cluster all
        // refuse both answer kinds on the wire and
        // constructed; info stays open. One stray glyph,
        // matched/nested pairs, quoted words, and a quoted
        // or bracketed word after a possessive stand (benign
        // list below and the single-stray pins here).
        for prompt in [
            "Welcome session\"':",
            "Password required\"':",
            "Welcome session \" ':",
            "Welcome session\" ' :",
            "Welcome session:\"':",
            "Welcome session\"\u{ff07}:",
            "Welcome session \u{ff02} ':",
            "Welcome session\"\u{55a}:",
            "Welcome session\u{ff07}\":",
            "Welcome \"':",
            "Welcome '\":",
            "Welcome session'\u{2019}:",
            "Password required'\u{2019}:",
            "Welcome session\u{2019}':",
            "Welcome session\"\u{2019}:",
            "Welcome session\u{2018}':",
            "Welcome session'\u{2018}:",
            "Welcome session'\u{bb}:",
            "Welcome session'\u{ab}:",
            "Welcome session'\u{201d}:",
            "Welcome session(' :",
            "Welcome session ( ' :",
            "Welcome session('",
            "Welcome session')",
            "Welcome session'(",
            "Welcome session\"( :",
            "Welcome session(\"",
            "Welcome session)\"",
            "Welcome session]':",
            "Welcome session' ]:",
            "Welcome session[\":",
            "Welcome session\"{:",
            "Password required('",
            "Welcome \"session\" (:",
            "Welcome 'session' ):",
            "Welcome (session) ':",
            "Welcome (session) (:",
            "Welcome [session] \":",
            "Welcome \"session\" ):",
            "Password (required) ':",
            "Welcome \"'session:",
            "Welcome '\"session:",
            "Welcome ('session:",
            "Welcome (\"session:",
        ] {
            for kind in ["visible", "secret"] {
                assert!(
                    decode_response(wire(kind, prompt).as_bytes()).is_err(),
                    "{kind} cross-kind dangling pair must refuse: {prompt}"
                );
            }
            assert!(
                decode_response(wire("info", prompt).as_bytes()).is_ok(),
                "info must pass: {prompt}"
            );
            for kind in [AuthMessageKind::Visible, AuthMessageKind::Secret] {
                let mut conv = GreetdConversation::new();
                conv.begin("alice").unwrap();
                assert!(
                    conv.on_response(GreetdResponse::AuthMessage {
                        kind,
                        message: prompt.into(),
                    })
                    .is_err(),
                    "{kind:?} cross-kind dangling pair must refuse: {prompt}"
                );
            }
        }
        // The dangling sweep itself: every ordered pair of
        // admitted quote/pair glyphs — symmetric quotes and
        // directional pair glyphs in every spelling — glued
        // behind a benign word refuses both answer kinds
        // (info open), and before a word refuses visible, so
        // no cross-kind/category spelling of the empty pair
        // is left unaccounted. A single admitted glyph
        // stands (separator sweep above).
        let dangling_glyphs: Vec<char> = (0..=0x10ffffu32)
            .filter_map(char::from_u32)
            .filter(|&c| pair_glyph(c).is_some() || symmetric_quote(c).is_some())
            .collect();
        assert!(
            dangling_glyphs.len() > 40,
            "dangling sweep must cover the admitted glyphs"
        );
        for &a in &dangling_glyphs {
            for &b in &dangling_glyphs {
                let prompt = format!("Welcome session{a}{b}:");
                for kind in ["visible", "secret"] {
                    assert!(
                        decode_response(wire(kind, &prompt).as_bytes()).is_err(),
                        "{kind} dangling pair U+{:04X} U+{:04X} must refuse: {prompt}",
                        a as u32,
                        b as u32
                    );
                }
                assert!(
                    decode_response(wire("info", &prompt).as_bytes()).is_ok(),
                    "info dangling pair U+{:04X} U+{:04X} must pass",
                    a as u32,
                    b as u32
                );
                let prompt = format!("Welcome {a}{b}session:");
                assert!(
                    decode_response(wire("visible", &prompt).as_bytes()).is_err(),
                    "visible preposed dangling pair U+{:04X} U+{:04X} must refuse: {prompt}",
                    a as u32,
                    b as u32
                );
            }
        }
        // Single stray glyphs, a possessive plus colon, a
        // bracketed word after a possessive, and dangling
        // glyphs separated by a word stand visible.
        for prompt in [
            "Welcome session\":",
            "Welcome session (:",
            "Welcome session ):",
            "Welcome session \u{2019}:",
            "Welcome session':",
            "Welcome users':",
            "Welcome users' (session):",
            "Welcome session\" welcome ':",
            "Welcome (session) [welcome]:",
            "Welcome 'session' \"welcome\":",
        ] {
            assert!(
                decode_response(wire("visible", prompt).as_bytes()).is_ok(),
                "visible single stray/possessive must pass: {prompt}"
            );
            assert!(
                decode_response(wire("secret", prompt).as_bytes()).is_err(),
                "secret single stray/possessive must refuse: {prompt}"
            );
            let mut conv = GreetdConversation::new();
            conv.begin("alice").unwrap();
            assert!(
                conv.on_response(GreetdResponse::AuthMessage {
                    kind: AuthMessageKind::Visible,
                    message: prompt.into(),
                })
                .is_ok(),
                "constructed visible single stray/possessive must pass: {prompt}"
            );
        }
        // Mask/symbol combining kin judge by category across
        // the admitted blocks, not by enumerated lists:
        // mask kin (zigzag above, arch/breve/tilde ties,
        // not-tilde/homothetic, diaeresis below, vertical
        // tilde) stand single glued and refuse doubled
        // behind a benign or secret word; symbol kin
        // (double ring below, inverted double arch above,
        // left angles, open marks) refuse glued single;
        // half-mark pairs spelled out (ligature, double
        // tilde, tilde below) weigh two and refuse, single
        // halves stand. Both answer kinds refuse on the
        // wire and constructed; info stays open.
        for cp in [
            0x035bu32, 0x032b, 0x035c, 0x035d, 0x0360, 0x0361, 0x034a, 0x034b, 0x0324, 0x033e,
        ] {
            let c = char::from_u32(cp).unwrap();
            let single = format!("Welcome{c}:");
            assert!(
                decode_response(wire("visible", &single).as_bytes()).is_ok(),
                "visible single glued mask U+{cp:04X} must stand"
            );
            for prompt in [format!("Welcome{c}{c}:"), format!("Password{c}{c}:")] {
                for kind in ["visible", "secret"] {
                    assert!(
                        decode_response(wire(kind, &prompt).as_bytes()).is_err(),
                        "{kind} doubled glued mask U+{cp:04X} must refuse: {prompt}"
                    );
                }
                assert!(
                    decode_response(wire("info", &prompt).as_bytes()).is_ok(),
                    "info must pass: {prompt}"
                );
                for kind in [AuthMessageKind::Visible, AuthMessageKind::Secret] {
                    let mut conv = GreetdConversation::new();
                    conv.begin("alice").unwrap();
                    assert!(
                        conv.on_response(GreetdResponse::AuthMessage {
                            kind,
                            message: prompt.clone(),
                        })
                        .is_err(),
                        "{kind:?} doubled glued mask U+{cp:04X} must refuse: {prompt}"
                    );
                }
            }
        }
        for cp in [0x035au32, 0x1ac7, 0x031a, 0x0349, 0x1ab7, 0x1ab8] {
            let c = char::from_u32(cp).unwrap();
            for prompt in [format!("Welcome{c}:"), format!("Password{c}:")] {
                for kind in ["visible", "secret"] {
                    assert!(
                        decode_response(wire(kind, &prompt).as_bytes()).is_err(),
                        "{kind} glued symbol U+{cp:04X} must refuse: {prompt}"
                    );
                }
                assert!(
                    decode_response(wire("info", &prompt).as_bytes()).is_ok(),
                    "info must pass: {prompt}"
                );
                for kind in [AuthMessageKind::Visible, AuthMessageKind::Secret] {
                    let mut conv = GreetdConversation::new();
                    conv.begin("alice").unwrap();
                    assert!(
                        conv.on_response(GreetdResponse::AuthMessage {
                            kind,
                            message: prompt.clone(),
                        })
                        .is_err(),
                        "{kind:?} glued symbol U+{cp:04X} must refuse: {prompt}"
                    );
                }
            }
        }
        for (left, right) in [
            (0xfe20u32, 0xfe21u32),
            (0xfe27, 0xfe28),
            (0xfe22, 0xfe23),
            (0xfe29, 0xfe2a),
        ] {
            let (l, r) = (
                char::from_u32(left).unwrap(),
                char::from_u32(right).unwrap(),
            );
            let single = format!("Welcome{l}:");
            assert!(
                decode_response(wire("visible", &single).as_bytes()).is_ok(),
                "visible single half mark U+{left:04X} must stand"
            );
            for prompt in [format!("Welcome{l}{r}:"), format!("Password{l}{r}:")] {
                for kind in ["visible", "secret"] {
                    assert!(
                        decode_response(wire(kind, &prompt).as_bytes()).is_err(),
                        "{kind} half-mark pair must refuse: {prompt}"
                    );
                }
                assert!(
                    decode_response(wire("info", &prompt).as_bytes()).is_ok(),
                    "info must pass: {prompt}"
                );
                for kind in [AuthMessageKind::Visible, AuthMessageKind::Secret] {
                    let mut conv = GreetdConversation::new();
                    conv.begin("alice").unwrap();
                    assert!(
                        conv.on_response(GreetdResponse::AuthMessage {
                            kind,
                            message: prompt.clone(),
                        })
                        .is_err(),
                        "{kind:?} half-mark pair must refuse: {prompt}"
                    );
                }
            }
        }
        // Arrow/harpoon spellings in every block: trailing
        // a benign or secret word they are dangling symbol
        // content refusing both answer kinds on both sinks
        // (info open); between letters they splice and the
        // rejoined word judges as written.
        for cp in [
            0x20d0u32, 0x20d1, 0x20d4, 0x20d5, 0x20d6, 0x20d7, 0x20e1, 0x20ec, 0x20ed, 0x20ee,
            0x20ef, 0x1ab3, 0x034d, 0x034e, 0x0362, 0x0350, 0x0354, 0x0355, 0x0356, 0x1dfe, 0x1dff,
        ] {
            let c = char::from_u32(cp).unwrap();
            for prompt in [
                format!("Welcome{c}:"),
                format!("Welcome{c}{c}:"),
                format!("Password{c}:"),
                format!("Password{c}{c}:"),
            ] {
                for kind in ["visible", "secret"] {
                    assert!(
                        decode_response(wire(kind, &prompt).as_bytes()).is_err(),
                        "{kind} trailing arrow U+{cp:04X} must refuse: {prompt}"
                    );
                }
                assert!(
                    decode_response(wire("info", &prompt).as_bytes()).is_ok(),
                    "info must pass: {prompt}"
                );
                for kind in [AuthMessageKind::Visible, AuthMessageKind::Secret] {
                    let mut conv = GreetdConversation::new();
                    conv.begin("alice").unwrap();
                    assert!(
                        conv.on_response(GreetdResponse::AuthMessage {
                            kind,
                            message: prompt.clone(),
                        })
                        .is_err(),
                        "{kind:?} trailing arrow U+{cp:04X} must refuse: {prompt}"
                    );
                }
            }
            let spliced_benign = format!("welco{c}me:");
            assert!(
                decode_response(wire("visible", &spliced_benign).as_bytes()).is_ok(),
                "visible arrow-spliced benign U+{cp:04X} must stand"
            );
            let spliced_secret = format!("p{c}assword:");
            assert!(
                decode_response(wire("secret", &spliced_secret).as_bytes()).is_ok(),
                "secret arrow-spliced secret U+{cp:04X} must pass masked"
            );
            assert!(
                decode_response(wire("visible", &spliced_secret).as_bytes()).is_err(),
                "visible arrow-spliced secret U+{cp:04X} must refuse echoed"
            );
        }
        // The combining sweep itself: every codepoint in
        // the admitted Latin/Greek/Cyrillic combining blocks
        // is accounted by category — a genuine diacritic
        // stands glued doubled under the stack bound and
        // refuses quadrupled past it; a mask spelling stands
        // single at weight one and refuses doubled (weight
        // two refuses single); a symbol or trailing arrow
        // spelling refuses single — on both sinks, info
        // open except a format spelling, which the wire
        // refuses for every kind. A future codepoint in
        // these blocks cannot re-open an unjudged spelling.
        let mut combining_swept = 0usize;
        for (lo, hi) in [
            (0x0300u32, 0x036f),
            (0x0483, 0x0489),
            (0x1ab0, 0x1aff),
            (0x1dc0, 0x1dff),
            (0x20d0, 0x20f0),
            (0x302a, 0x302f),
            (0xfe20, 0xfe2f),
        ] {
            for cp in lo..=hi {
                let c = char::from_u32(cp).unwrap();
                combining_swept += 1;
                let single = format!("Welcome{c}:");
                let doubled = format!("Welcome{c}{c}:");
                if crate::is_format_spoof(c) {
                    for kind in ["visible", "secret", "info"] {
                        assert!(
                            decode_response(wire(kind, &single).as_bytes()).is_err(),
                            "{kind} format combining U+{cp:04X} must refuse on wire"
                        );
                    }
                    continue;
                }
                match combining_judgement(c) {
                    CombiningJudgement::Diacritic => {
                        assert!(
                            decode_response(wire("visible", &doubled).as_bytes()).is_ok(),
                            "visible doubled diacritic U+{cp:04X} must stand"
                        );
                        let quadrupled = format!("Welcome{c}{c}{c}{c}:");
                        for kind in ["visible", "secret"] {
                            assert!(
                                decode_response(wire(kind, &quadrupled).as_bytes()).is_err(),
                                "{kind} quadrupled diacritic U+{cp:04X} must refuse"
                            );
                        }
                    }
                    CombiningJudgement::Mask(1) => {
                        assert!(
                            decode_response(wire("visible", &single).as_bytes()).is_ok(),
                            "visible single glued mask U+{cp:04X} must stand"
                        );
                        for kind in ["visible", "secret"] {
                            assert!(
                                decode_response(wire(kind, &doubled).as_bytes()).is_err(),
                                "{kind} doubled glued mask U+{cp:04X} must refuse"
                            );
                        }
                    }
                    CombiningJudgement::Mask(_) | CombiningJudgement::Symbol => {
                        for kind in ["visible", "secret"] {
                            assert!(
                                decode_response(wire(kind, &single).as_bytes()).is_err(),
                                "{kind} glued symbol/double mask U+{cp:04X} must refuse"
                            );
                        }
                    }
                    CombiningJudgement::Arrow => {
                        for kind in ["visible", "secret"] {
                            assert!(
                                decode_response(wire(kind, &single).as_bytes()).is_err(),
                                "{kind} trailing arrow U+{cp:04X} must refuse"
                            );
                        }
                    }
                }
                if combining_judgement(c) != CombiningJudgement::Diacritic {
                    assert!(
                        decode_response(wire("info", &doubled).as_bytes()).is_ok(),
                        "info doubled combining U+{cp:04X} must pass"
                    );
                    for kind in [AuthMessageKind::Visible, AuthMessageKind::Secret] {
                        let mut conv = GreetdConversation::new();
                        conv.begin("alice").unwrap();
                        assert!(
                            conv.on_response(GreetdResponse::AuthMessage {
                                kind,
                                message: doubled.clone(),
                            })
                            .is_err(),
                            "{kind:?} doubled combining U+{cp:04X} must refuse"
                        );
                    }
                }
            }
        }
        assert!(
            combining_swept > 300,
            "combining sweep must cover the admitted blocks"
        );
        // The separator sweep itself: every glyph structural
        // punctuation or the mask judgement admits, doubled
        // behind a benign word, refuses both answer kinds on
        // both sinks, so a future range admission cannot
        // re-open an unaccounted glyph. A single admitted
        // glyph stands visible, except a multi-weight mask
        // glyph (ellipsis, two-dot leader, double danda),
        // which refuses alone.
        let mut admitted = 0usize;
        for cp in 0..=0x10ffffu32 {
            let Some(c) = char::from_u32(cp) else {
                continue;
            };
            if !structural_separator(c) && mask_glyph_weight(c).is_none() {
                continue;
            }
            admitted += 1;
            let doubled = format!("Welcome {c}{c}:");
            for kind in ["visible", "secret"] {
                assert!(
                    decode_response(wire(kind, &doubled).as_bytes()).is_err(),
                    "{kind} doubled admitted U+{cp:04X} must refuse"
                );
            }
            assert!(
                decode_response(wire("info", &doubled).as_bytes()).is_ok(),
                "info doubled admitted U+{cp:04X} must pass"
            );
            for kind in [AuthMessageKind::Visible, AuthMessageKind::Secret] {
                let mut conv = GreetdConversation::new();
                conv.begin("alice").unwrap();
                assert!(
                    conv.on_response(GreetdResponse::AuthMessage {
                        kind,
                        message: doubled.clone(),
                    })
                    .is_err(),
                    "{kind:?} doubled admitted U+{cp:04X} must refuse"
                );
            }
            let single = format!("Welcome {c}");
            if mask_glyph_weight(c).is_some_and(|weight| weight > 1) {
                assert!(
                    decode_response(wire("visible", &single).as_bytes()).is_err(),
                    "visible multi-weight mask U+{cp:04X} must refuse alone"
                );
            } else {
                assert!(
                    decode_response(wire("visible", &single).as_bytes()).is_ok(),
                    "visible single admitted U+{cp:04X} must stand"
                );
                assert!(
                    decode_response(wire("secret", &single).as_bytes()).is_err(),
                    "secret single admitted U+{cp:04X} must refuse"
                );
            }
        }
        assert!(admitted > 100, "sweep must cover the admitted set");
        // Combining marks still splice/rejoin, and structural
        // punctuation still separates benign neighbours. A
        // single dot/underscore/dash-class mark in any
        // spelling stays structural, and hyphenated benign
        // words stand.
        for prompt in [
            "welco\u{301}me:",
            "welcome\u{301}:",
            "welcome\u{5be}session:",
            "Welcome \u{5be} Session:",
            "(Welcome):",
            "Welcome!",
            "Welcome. Session:",
            "Welcome?!:",
            "Welcome (session):",
            "Session [1]:",
            "Welcome, session:",
            "Welcome; session:",
            "Welcome? session:",
            "Welcome! session:",
            "Welcome / session:",
            "Welcome \\ session:",
            "Welcome,:",
            "Welcome;:",
            "Welcome?:",
            "Welcome/:",
            "'Welcome':",
            "\"Welcome\":",
            "'Welcome' 'session':",
            "\"Welcome\" \"session\":",
            "\u{201c}Welcome\u{201d} \u{201c}session\u{201d}:",
            "\u{ab}Welcome\u{bb}:",
            "(Welcome) (session):",
            "[Welcome] [session]:",
            "Welcome (session) [1]:",
            "Session: [1]:",
            "\u{bf}Welcome?:",
            "\u{a1}Welcome!:",
            "Welcome\u{964} Session:",
            "Welcome\u{60c} session:",
            "Welcome\u{ff0c} session:",
            "Sessions:",
            "Attempts:",
            "Welcome - Session:",
            "Welcome \u{2014} Session:",
            "Welcome-session:",
            "Welcome_session:",
            "Session\u{3002}",
            "Welcome\u{ff0e} Session:",
            "Region:",
            "Host:",
            "Server:",
            "Device:",
            "Network:",
            "Domain:",
            // Wave dash single, salad-bound neighbours,
            // possessives, quoted words, nested distinct
            // pairs, single glued mask marks, and stacked
            // diacritics stand.
            "Welcome \u{301c}:",
            "Welcome\u{301c}session:",
            "\"Welcome?!\":",
            "'Welcome?!':",
            "Welcome?! 'session':",
            "Welcome ([session]):",
            "Welcome ([{session}]):",
            "Welcome users':",
            "Welcome session's:",
            "Welcome session's domain:",
            "Welcome users' 'session':",
            "'session's' welcome:",
            "Welcome\u{332}:",
            "Welcome\u{304}:",
            "Welcome\u{323}:",
            "welcome\u{301}\u{300}:",
            // Single glued mask kin, a three-mark diacritic
            // stack, harpoon/ring/cedilla splices, and
            // clusters within the bound plus the single
            // matched completion stand.
            "Welcome\u{320}:",
            "Welcome\u{329}:",
            "Welcome\u{358}:",
            "Welcome\u{fe26}:",
            "Welcome\u{fe24}:",
            "Welcome\u{483}:",
            "Welcome\u{302e}:",
            "welcome\u{302}\u{301}\u{323}:",
            "welcome\u{301}\u{301}\u{301}:",
            "welco\u{20d0}me:",
            "welcome\u{30a}:",
            "welcome\u{327}:",
            "Welcome \"session\" ,;?",
            "Welcome (session) ,;?",
            "Welcome ([session]),:",
            "Welcome ([session])?:",
            "([\"Welcome\"]):",
            "Welcome (\"session\"):",
        ] {
            assert!(
                decode_response(wire("visible", prompt).as_bytes()).is_ok(),
                "visible benign must pass: {prompt}"
            );
            assert!(
                decode_response(wire("secret", prompt).as_bytes()).is_err(),
                "secret benign must refuse: {prompt}"
            );
        }
        assert!(
            decode_response(wire("secret", "pass\u{301}word:").as_bytes()).is_ok(),
            "combining-spliced secret must pass masked"
        );
        assert!(
            decode_response(wire("secret", "Password\u{332}:").as_bytes()).is_ok(),
            "single glued low line must stand as one structural mark"
        );
        assert!(
            decode_response(wire("secret", "Password\u{320}:").as_bytes()).is_ok(),
            "single glued minus-below must stand as one structural mark"
        );
        for prompt in [
            "Password 6-8 characters:",
            "Step 1. Password:",
            "Password (required):",
            "Password [required]:",
            "Password 'required':",
            "Password \"required\":",
        ] {
            assert!(
                decode_response(wire("secret", prompt).as_bytes()).is_ok(),
                "secret with single structural mark must pass: {prompt}"
            );
            assert!(
                decode_response(wire("visible", prompt).as_bytes()).is_err(),
                "visible secret must refuse: {prompt}"
            );
        }
        // A bare number is neutral, not benign: alone or with
        // filler it refuses both kinds; beside a named secret
        // or benign noun the named word decides.
        for prompt in [
            "1234:",
            "\u{ff11}\u{ff12}\u{ff13}\u{ff14}:",
            "\u{2460}\u{2461}\u{2462}\u{2463}:",
            "Enter 1:",
            "Step 2:",
        ] {
            for kind in ["visible", "secret"] {
                assert!(
                    decode_response(wire(kind, prompt).as_bytes()).is_err(),
                    "{kind} bare number must refuse: {prompt}"
                );
            }
            assert!(
                decode_response(wire("info", prompt).as_bytes()).is_ok(),
                "info must pass: {prompt}"
            );
        }
        for prompt in ["Step 2 password:", "2FA:"] {
            assert!(prompt_secret_terms(prompt), "secret: {prompt}");
            assert!(
                decode_response(wire("visible", prompt).as_bytes()).is_err(),
                "visible secret must refuse: {prompt}"
            );
            assert!(
                decode_response(wire("secret", prompt).as_bytes()).is_ok(),
                "secret secret must pass: {prompt}"
            );
        }
        assert!(
            decode_response(wire("visible", "Attempt 2:").as_bytes()).is_ok(),
            "number beside a benign noun stands visible"
        );
        // Card/phone name credential-bearing answers: secret,
        // including fused compounds, plurals, derivational and
        // leet kin. Spaced access/store forms carry an unknown
        // word and refuse both kinds (stricter, not a channel).
        for prompt in [
            "Card:",
            "Smart card:",
            "Master card:",
            "Mastercard:",
            "Accesscard:",
            "Storecard:",
            "Insert card:",
            "Phone:",
            "Mobile phone:",
            "Smartphone:",
            "Verify phone:",
            "Cards:",
            "Phones:",
            "Carding:",
            "Phoning:",
            "c4rd:",
            "ph0ne:",
            "m@stercard:",
        ] {
            assert!(prompt_secret_terms(prompt), "secret: {prompt}");
            assert!(
                decode_response(wire("visible", prompt).as_bytes()).is_err(),
                "visible secret must refuse: {prompt}"
            );
            assert!(
                decode_response(wire("secret", prompt).as_bytes()).is_ok(),
                "secret secret must pass: {prompt}"
            );
        }
        for prompt in ["Access card:", "Store card:"] {
            for kind in ["visible", "secret"] {
                assert!(
                    decode_response(wire(kind, prompt).as_bytes()).is_err(),
                    "{kind} unknown+secret must refuse: {prompt}"
                );
            }
        }
        // Address and location are identity nouns: masked
        // collection refuses, visible collection binds to
        // the session username (so an address/location
        // answer cannot be collected unless it is the
        // username itself). Region/host/server/device/
        // network/domain stand as login-context choices
        // (pinned benign above).
        for prompt in [
            "Address:",
            "Addresses:",
            "Addressing:",
            "Email address:",
            "Location:",
            "Locations:",
        ] {
            assert!(prompt_username_terms(prompt), "identity: {prompt}");
            assert!(!prompt_secret_terms(prompt), "not secret: {prompt}");
            assert!(
                decode_response(wire("secret", prompt).as_bytes()).is_err(),
                "secret identity must refuse: {prompt}"
            );
            assert!(
                decode_response(wire("visible", prompt).as_bytes()).is_ok(),
                "visible identity must pass bound: {prompt}"
            );
        }
        let mut conv = GreetdConversation::new();
        conv.begin("alice").unwrap();
        conv.on_response(GreetdResponse::AuthMessage {
            kind: AuthMessageKind::Visible,
            message: "Address:".into(),
        })
        .unwrap();
        assert!(conv
            .check_answer(&AuthAnswer::Visible("alice@example.com".into()))
            .is_err());
        assert!(conv
            .check_answer(&AuthAnswer::Visible("alice".into()))
            .is_ok());
        let mut conv = GreetdConversation::new();
        conv.begin("alice").unwrap();
        conv.on_response(GreetdResponse::AuthMessage {
            kind: AuthMessageKind::Visible,
            message: "Location:".into(),
        })
        .unwrap();
        assert!(conv
            .check_answer(&AuthAnswer::Visible("home".into()))
            .is_err());
        assert!(conv
            .check_answer(&AuthAnswer::Visible("alice".into()))
            .is_ok());
        // Benign derivational kin no longer stand on a benign
        // root: unknown, refusing both kinds.
        for prompt in ["Typing:", "Hosting:", "Welcoming:"] {
            for kind in ["visible", "secret"] {
                assert!(
                    decode_response(wire(kind, prompt).as_bytes()).is_err(),
                    "{kind} benign kin must refuse: {prompt}"
                );
            }
        }
    }

    #[test]
    fn auth_depth_username_prompt_answer_must_match_session() {
        // PAM re-asking the username visibly must not switch
        // the authenticated user away from the bound one.
        let mut conv = GreetdConversation::new();
        conv.begin("alice").unwrap();
        conv.on_response(GreetdResponse::AuthMessage {
            kind: AuthMessageKind::Visible,
            message: "Username:".into(),
        })
        .unwrap();
        let err = conv
            .check_answer(&AuthAnswer::Visible("root".into()))
            .unwrap_err()
            .to_string();
        assert!(!err.contains("root"), "typed name not echoed: {err}");
        // Prompt still outstanding after the refusal.
        assert_eq!(
            conv.state(),
            ConversationState::Authenticating {
                pending: Some(AuthMessageKind::Visible)
            }
        );
        assert!(conv
            .check_answer(&AuthAnswer::Visible("alice".into()))
            .is_ok());
        // Whitespace-only visible answers are empty answers.
        assert!(conv
            .check_answer(&AuthAnswer::Visible("   ".into()))
            .is_err());
    }

    #[test]
    fn auth_depth_username_cleared_on_failure_kept_on_started() {
        // Auth failure: binding cleared, cancel is a clean
        // local no-op (no live session at greetd).
        let mut conv = GreetdConversation::new();
        conv.begin("alice").unwrap();
        conv.on_response(GreetdResponse::Error {
            kind: GreetdErrorKind::Auth,
            description: "no".into(),
        })
        .unwrap();
        assert_eq!(conv.state(), ConversationState::AuthFailed);
        assert_eq!(conv.username(), None);
        assert!(conv.cancel().is_ok());
        assert_eq!(conv.state(), ConversationState::Cancelled);

        // General failure and out-of-sequence: binding cleared.
        let mut conv = GreetdConversation::new();
        conv.begin("alice").unwrap();
        conv.on_response(GreetdResponse::Error {
            kind: GreetdErrorKind::General,
            description: "boom".into(),
        })
        .unwrap();
        assert_eq!(conv.username(), None);
        assert!(conv.cancel().is_err(), "desynced stream stays Failed");

        let mut conv = GreetdConversation::new();
        conv.begin("alice").unwrap();
        conv.on_response(GreetdResponse::AuthMessage {
            kind: AuthMessageKind::Secret,
            message: "Password:".into(),
        })
        .unwrap();
        assert!(conv.on_response(GreetdResponse::Success).is_err());
        assert_eq!(conv.username(), None);

        // Started: a refused cancel keeps the session record.
        let mut conv = GreetdConversation::new();
        conv.begin("alice").unwrap();
        conv.on_response(GreetdResponse::Success).unwrap();
        assert!(conv.mark_starting());
        conv.on_response(GreetdResponse::Success).unwrap();
        assert_eq!(conv.state(), ConversationState::Started);
        assert!(conv.cancel().is_err());
        assert_eq!(conv.username(), Some("alice"));
        conv.mark_transport_failed();
        assert_eq!(conv.state(), ConversationState::Started);
        assert_eq!(conv.username(), Some("alice"));
    }

    #[test]
    fn auth_depth_env_key_length_and_wipe_and_error_source() {
        let cmd = vec!["/usr/bin/true".to_string()];
        // An allowlisted prefix does not bless an unbounded key.
        let long_key = format!("LC_{}=C", "A".repeat(200));
        assert!(validate_start(&cmd, &[long_key]).is_err());
        assert!(validate_start(&cmd, &["LC_TIME=C".into()]).is_ok());

        // wipe_string empties the string; wipe_spare zeroes
        // the capacity where popped secret bytes survive.
        let mut secret = "hunter2".to_string();
        wipe_string(&mut secret);
        assert!(secret.is_empty());
        let mut bytes = b"hunter2".to_vec();
        bytes.truncate(3);
        wipe_spare(&mut bytes);
        assert!(bytes
            .spare_capacity_mut()
            .iter()
            .all(|slot| unsafe { *slot.as_ptr() } == 0));

        // Io errors chain to their source.
        use std::error::Error as _;
        let err = GreetdError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "x"));
        assert!(err.source().is_some());
        assert!(GreetdError::Invalid("x".into()).source().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn auth_depth_connect_message_names_expected_socket() {
        let err = match GreetdClient::connect_path(std::path::Path::new("/run/other.sock")) {
            Ok(_) => panic!("must refuse"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("greetd-<pid>.sock"), "{err}");
    }
}

#[cfg(test)]
mod proof119_tests {
    use super::*;

    #[test]
    fn proof119_session_env_loader_and_redirect_vars_refused() {
        let cmd = vec!["/usr/bin/crabby-shell".to_string()];
        for env in [
            "PYTHONPATH=/tmp/evil",
            "PYTHONSTARTUP=/tmp/evil.py",
            "PYTHONHOME=/tmp/evil",
            "NODE_OPTIONS=--require=/tmp/evil.js",
            "NODE_PATH=/tmp/evil",
            "RUBYLIB=/tmp/evil",
            "RUBYOPT=-r/tmp/evil",
            "PERL5LIB=/tmp/evil",
            "PERL5OPT=-Mevil",
            "LUA_PATH=/tmp/?.lua",
            "LUA_CPATH=/tmp/?.so",
            "JAVA_TOOL_OPTIONS=-javaagent:/tmp/evil.jar",
            "_JAVA_OPTIONS=-javaagent:/tmp/evil.jar",
            "JDK_JAVA_OPTIONS=-javaagent:/tmp/evil.jar",
            "GIT_SSH_COMMAND=/tmp/evil",
            "GIT_ASKPASS=/tmp/evil",
            "SSH_ASKPASS=/tmp/evil",
            "SUDO_ASKPASS=/tmp/evil",
            "GIT_CONFIG_COUNT=1",
            "GIT_CONFIG_KEY_0=core.sshCommand",
            "XDG_CONFIG_HOME=/tmp/evil",
            "XDG_DATA_HOME=/tmp/evil",
            "XDG_CACHE_HOME=/tmp/evil",
            "XDG_STATE_HOME=/tmp/evil",
            "XDG_CONFIG_DIRS=/tmp/evil",
            "XDG_DATA_DIRS=/tmp/evil",
            "DBUS_SYSTEM_BUS_ADDRESS=unix:path=/tmp/evil",
            "AT_SPI_BUS_ADDRESS=unix:path=/tmp/evil",
            "WAYLAND_SOCKET=3",
            "GLIBC_TUNABLES=glibc.malloc.check=1",
            "GCONV_PATH=/tmp/evil",
            "LOCPATH=/tmp/evil",
            "NLSPATH=/tmp/evil/%N",
            "MALLOC_TRACE=/tmp/evil",
        ] {
            assert!(
                validate_start(&cmd, &[env.to_string()]).is_err(),
                "env {env} refused"
            );
        }
        // Benign session env stays allowed (pins).
        for env in [
            "LANG=en_US.UTF-8",
            "XDG_SESSION_TYPE=wayland",
            "TERM=xterm-256color",
        ] {
            assert!(
                validate_start(&cmd, &[env.to_string()]).is_ok(),
                "env {env} allowed"
            );
        }
    }
}

#[cfg(test)]
mod proof157_tests {
    use super::*;

    #[test]
    fn proof157_peer_text_and_error_type_are_writer_shaped() {
        // U+1680 OGHAM SPACE MARK is in the canonical format/
        // space-spoof set other crates refuse; a PAM prompt
        // padded with it paints a blank-looking prompt.
        for payload in [
            "{\"type\":\"auth_message\",\"auth_message_type\":\"secret\",\"auth_message\":\"Password:\\u1680\"}",
            "{\"type\":\"auth_message\",\"auth_message_type\":\"secret\",\"auth_message\":\"\"}",
            "{\"type\":\"auth_message\",\"auth_message_type\":\"info\",\"auth_message\":\"  \\n\\t\"}",
            "{\"type\":\"error\",\"error_type\":\"\",\"description\":\"nope\"}",
            "{\"type\":\"error\",\"error_type\":\"Auth_Error\",\"description\":\"nope\"}",
            "{\"type\":\"error\",\"error_type\":\"9lives\",\"description\":\"nope\"}",
            "{\"type\":\"error\",\"error_type\":\"auth_error\",\"description\":\"\"}",
        ] {
            assert!(
                decode_response(payload.as_bytes()).is_err(),
                "{payload:?} must refuse"
            );
        }
        // Pins: ordinary prompt and snake_case unknown kind pass.
        assert!(decode_response(
            b"{\"type\":\"auth_message\",\"auth_message_type\":\"secret\",\"auth_message\":\"Password: \"}"
        )
        .is_ok());
        assert!(decode_response(
            b"{\"type\":\"error\",\"error_type\":\"future_kind2\",\"description\":\"nope\"}"
        )
        .is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn proof157_greetd_socket_path_spelling_is_clean() {
        for dirty in [
            "//run/greetd.sock",
            "/run//greetd.sock",
            "/run/./greetd.sock",
            "/run/greetd.sock/",
            "/run/.",
            "/.",
        ] {
            match GreetdClient::connect_path(std::path::Path::new(dirty)) {
                Err(GreetdError::Invalid(_)) => {}
                Err(e) => panic!("{dirty:?} must be Invalid, got {e}"),
                Ok(_) => panic!("{dirty:?} must refuse"),
            }
        }
    }
}

#[cfg(all(test, unix))]
mod proof157_euid_tests {
    use super::parse_euid;

    #[test]
    fn proof157_euid_is_exact_kernel_spelling() {
        assert_eq!(
            parse_euid("Name:\tx\nUid:\t1000\t1001\t1001\t1001\n"),
            Some(1001)
        );
        for bad in [
            "Uid: 1000 1001 1001 1001\n",
            "Uid:\t01000\t1001\t1001\t1001\n",
            "Uid:\t1000\t1001\n",
            "Uid:\t1000\t1001\t1001\t1001\t1001\n",
            "Uid:\t1000\t1001\t1001\t1001\nUid:\t0\t0\t0\t0\n",
            "Uid:\t1000\t+1001\t1001\t1001\n",
            "NoUid:\t1000\t1001\t1001\t1001\n",
        ] {
            assert_eq!(parse_euid(bad), None, "{bad:?}");
        }
    }
}

#[cfg(test)]
mod proof173_tests {
    use super::validate_username;
    #[test]
    fn proof173_dot_only_usernames_refused() {
        for bad in [".", "..", "..."] {
            assert!(validate_username(bad).is_err(), "{bad:?} is not a user");
        }
        for good in ["roshan", "first.last", "user@domain"] {
            assert!(validate_username(good).is_ok(), "{good:?}");
        }
    }
}

#[cfg(test)]
mod auth_resume1_tests {
    use super::*;
    #[test]
    fn secret_and_frame_buffers_preallocated_no_realloc_residue() {
        let mut s = SecretAnswer::new();
        let cap = s.bytes.capacity();
        for _ in 0..100 {
            assert!(s.push('x'));
        }
        assert_eq!(s.bytes.capacity(), cap);
        // Loader/code-exec env vars refused.
        for k in [
            "GTK_MODULES=/tmp/x.so",
            "QT_PLUGIN_PATH=/tmp",
            "OPENSSL_CONF=/tmp/x",
            "SSLKEYLOGFILE=/tmp/k",
            "LESSOPEN=|id",
        ] {
            assert!(
                validate_start(&["/bin/true".into()], &[k.into()]).is_err(),
                "{k}"
            );
        }
        // Escaped-length accounting includes overhead/6x escape.
        let arg = "\"".repeat(50_000);
        assert!(validate_start(&["/bin/true".into(), arg], &[]).is_err());
    }
}

#[cfg(test)]
mod auth3_tests {
    use super::*;

    #[test]
    fn auth3_env_denylist_bypass_class_refused() {
        for entry in [
            "NODE_TLS_REJECT_UNAUTHORIZED=0",
            "GIT_EXEC_PATH=/tmp/evil",
            "TMPDIR=/tmp/evil",
            "XAUTHORITY=/tmp/evil",
            "KRB5CCNAME=/tmp/evil",
            "SSL_CERT_FILE=/tmp/evil",
            "PYTHONBREAKPOINT=evil",
            "DOCKER_HOST=tcp://evil",
            "XDG_SESSION_ID=1",
            "SUDO_USER=root",
            "LUA_INIT=@/tmp/evil",
        ] {
            assert!(
                validate_start(&["/usr/bin/crabby-shell".into()], &[entry.into()]).is_err(),
                "{entry} must be refused"
            );
        }
        // Benign session env still passes.
        assert!(validate_start(
            &["/usr/bin/crabby-shell".into()],
            &["LANG=en_US.UTF-8".into(), "XDG_SESSION_TYPE=wayland".into()],
        )
        .is_ok());
    }
}

#[cfg(test)]
mod auth4_tests {
    use super::*;
    #[test]
    fn auth4_env_and_empty_answer_and_failure_cap() {
        let cmd = vec!["/usr/bin/crabby-shell".to_string()];
        for env in [
            "PROMPT_COMMAND=id",
            "ERL_AFLAGS=-eval x",
            "ASAN_OPTIONS=log_path=/tmp/x",
            "npm_config_prefix=/tmp",
            "XDG_SESSION_TYPE=evil",
            "CARGO_BUILD_RUSTC_WRAPPER=/tmp/x",
        ] {
            assert!(validate_start(&cmd, &[env.into()]).is_err(), "{env}");
        }
        assert!(validate_start(&cmd, &["XDG_SESSION_TYPE=tty".into()]).is_ok());
        // Empty answers refused locally.
        let mut conv = GreetdConversation::new();
        conv.begin("user").unwrap();
        conv.on_response(GreetdResponse::AuthMessage {
            kind: AuthMessageKind::Secret,
            message: "Password:".into(),
        })
        .unwrap();
        assert!(conv
            .check_answer(&AuthAnswer::Secret(SecretAnswer::new()))
            .is_err());
        // Cumulative failure cap.
        let mut conv = GreetdConversation::new();
        for _ in 0..MAX_FAILED_ATTEMPTS {
            conv.begin("user").unwrap();
            conv.on_response(GreetdResponse::Error {
                kind: GreetdErrorKind::Auth,
                description: "no".into(),
            })
            .unwrap();
        }
        assert_eq!(conv.failed_attempts(), MAX_FAILED_ATTEMPTS);
        assert!(conv.begin("user").is_err());
    }
}

#[cfg(test)]
mod auth6_tests {
    use super::*;

    #[test]
    fn auth6_env_loader_and_identity_vars_refused() {
        let cmd = vec!["/usr/bin/true".to_string()];
        for entry in [
            "LUA_PATH_5_4=/tmp/x",
            "LUA_CPATH_5_4=/tmp/x",
            "OCL_ICD_VENDORS=/tmp/x",
            "SDL_DYNAMIC_API=/tmp/x.so",
            "MAGICK_CODER_MODULE_PATH=/tmp",
            "CPATH=/tmp",
            "LIBRARY_PATH=/tmp",
            "CC=/tmp/cc",
            "RIPGREP_CONFIG_PATH=/tmp/rg",
            "FZF_DEFAULT_OPTS=--preview=/tmp/x",
            "CURL_HOME=/tmp",
            "WGETRC=/tmp/wgetrc",
            "DOCKER_CONFIG=/tmp",
            "GOTOOLCHAIN=local",
            "ANSIBLE_CONFIG=/tmp/a.cfg",
            "LESS=--open",
            "TZ=UTC",
            "PWD=/tmp",
            "USERNAME=root",
            "HOSTNAME=evil",
            "CREDENTIALS_DIRECTORY=/tmp",
            "INVOCATION_ID=abc",
        ] {
            assert!(
                validate_start(&cmd, &[entry.to_string()]).is_err(),
                "{entry} must be refused"
            );
        }
        assert!(validate_start(&cmd, &["LANG=en_US.UTF-8".to_string()]).is_ok());
    }

    #[test]
    fn auth6_secret_prompt_cap_and_username_binding() {
        let mut conv = GreetdConversation::new();
        conv.begin("alice").unwrap();
        assert_eq!(conv.username(), Some("alice"));
        for _ in 0..MAX_SECRET_PROMPTS {
            conv.on_response(GreetdResponse::AuthMessage {
                kind: AuthMessageKind::Secret,
                message: "Password:".into(),
            })
            .unwrap();
            conv.mark_answer_sent();
        }
        // Fifth secret prompt in one attempt: milking guesses
        // inside a single faillock attempt.
        assert!(conv
            .on_response(GreetdResponse::AuthMessage {
                kind: AuthMessageKind::Secret,
                message: "Password:".into(),
            })
            .is_err());
        assert_eq!(conv.state(), ConversationState::Failed);
        assert_eq!(conv.username(), None);
    }

    #[cfg(unix)]
    #[test]
    fn auth6_connect_path_requires_greetd_socket_name() {
        for path in [
            "/run/other.sock",
            "/run/greetd.sock",
            "/run/greetd-0.sock",
            "/run/greetd-01.sock",
            "/home/alice/greetd-123.sock.bak",
            "/run/greetd-12345678901.sock",
        ] {
            let err = match GreetdClient::connect_path(std::path::Path::new(path)) {
                Ok(_) => panic!("{path} must be refused"),
                Err(e) => e.to_string(),
            };
            assert!(err.contains("clean absolute"), "{path}: {err}");
        }
    }
}

#[cfg(test)]
mod auth7_tests {
    use super::*;

    #[test]
    fn auth7_env_allowlist_username_and_prompt_kind() {
        let cmd = vec!["/usr/bin/crabby-shell".to_string()];
        for env in [
            "EXINIT=!id",
            "MAKEFILES=/tmp/evil.mk",
            "GITHUB_TOKEN=x",
            "SASL_PATH=/tmp/p",
        ] {
            assert!(validate_start(&cmd, &[env.to_string()]).is_err(), "{env}");
        }
        assert!(validate_start(&cmd, &["LC_TIME=C".into(), "TERM=xterm".into()]).is_ok());
        for user in ["+@admins", ".root", "root.", "a..b", "user@@evil", "user@"] {
            assert!(validate_username(user).is_err(), "{user}");
        }
        assert!(validate_username("first.last@domain").is_ok());
        let visible_pw =
            br#"{"type":"auth_message","auth_message_type":"visible","auth_message":"Password:"}"#;
        assert!(decode_response(visible_pw).is_err());
        let secret_user =
            br#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Username:"}"#;
        assert!(decode_response(secret_user).is_err());
        let secret_pw =
            br#"{"type":"auth_message","auth_message_type":"secret","auth_message":"Password:"}"#;
        let resp = decode_response(secret_pw).unwrap();
        assert!(!format!("{resp:?}").contains("Password"));
    }
}
