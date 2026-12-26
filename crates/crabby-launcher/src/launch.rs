//! Launch plans: an app entry plus optional extra arguments,
//! validated into an argv vector that is spawned directly with
//! `std::process::Command`. There is no shell anywhere in the
//! path, so shell metacharacters in names or arguments are inert
//! data, and a plan can be shown to the user (or an agent's
//! caller) for confirmation before anything runs.

use crate::registry::AppEntry;

/// A validated, ready-to-spawn launch. Fields are public for
/// display, so [`execute`] re-validates the whole plan before
/// spawning: a plan mutated after [`plan_for`] (or built by
/// hand) cannot smuggle a different target past the checks.
#[derive(Clone, PartialEq)]
pub struct LaunchPlan {
    pub app_id: String,
    pub app_name: String,
    pub program: String,
    pub args: Vec<String>,
    /// Working directory to start in (from a parsed `.lnk`),
    /// applied with `Command::current_dir`; `None` inherits.
    pub working_dir: Option<String>,
    /// App asked for a terminal (freedesktop `Terminal=true`).
    /// The executor wraps it in `$TERMINAL -e` when set; without
    /// a known terminal it spawns directly and says so.
    pub needs_terminal: bool,
}

impl std::fmt::Debug for LaunchPlan {
    /// Args can carry credentials (`--token ...`); Debug output
    /// lands in logs, so secret-shaped args are redacted here
    /// and in [`LaunchPlan::display`], never printed raw.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaunchPlan")
            .field("app_id", &self.app_id)
            .field("app_name", &safe_label(&self.app_name))
            .field("program", &self.program)
            .field("args", &display_args(&self.args))
            .field("working_dir", &self.working_dir)
            .field("needs_terminal", &self.needs_terminal)
            .finish()
    }
}

impl LaunchPlan {
    /// Display form (quoted where needed, secret-shaped args
    /// redacted). Never re-parsed.
    pub fn display(&self) -> String {
        let mut out = display_argv(&self.argv());
        if let Some(dir) = &self.working_dir {
            out.push_str(&format!(" (working directory {})", quote(dir)));
        }
        out
    }

    /// Full argv including the program.
    pub fn argv(&self) -> Vec<String> {
        let mut v = vec![self.program.clone()];
        v.extend(self.args.iter().cloned());
        v
    }
}

/// Display quoting that cannot spoof a second line or hide a
/// trailing backslash: control and bidi-format characters are
/// escaped, never emitted raw. Display only, never re-parsed.
fn format_char(c: char) -> bool {
    crate::is_format_spoof(c)
}

pub(crate) fn quote(s: &str) -> String {
    let needs = s.is_empty()
        || s.chars()
            .any(|c| c.is_whitespace() || c == '"' || c.is_control() || format_char(c));
    if !needs {
        return s.to_string();
    }
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || format_char(c) => {
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Bounded, escaped label for error messages: an app name or
/// note carrying newlines, bidi overrides or kilobytes of text
/// cannot spoof extra log lines or flood an error surface.
pub(crate) fn safe_label(s: &str) -> String {
    let mut capped: String = s.chars().take(80).collect();
    if s.chars().count() > 80 {
        capped.push('\u{2026}');
    }
    if capped
        .chars()
        .any(|c| c.is_control() || format_char(c) || c == '"')
    {
        quote(&capped)
    } else {
        capped
    }
}

const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "token",
    "secret",
    "api-key",
    "apikey",
    "api_key",
    "access-key",
    "access_key",
    "private-key",
    "private_key",
    "authorization",
    "credential",
    "client-secret",
    "session-key",
    "auth-key",
];

/// True when `arg` is a flag naming a secret (`--token`,
/// `--password=x`, `API_KEY=x`, a URL with userinfo, a
/// `Bearer ...` value). Returns the redacted display form.
fn redacted_arg(arg: &str) -> Option<String> {
    let lower = arg.to_ascii_lowercase();
    // URL userinfo: scheme://user:pass@host
    if let Some((_, rest)) = lower.split_once("://") {
        if rest.split('/').next().is_some_and(|a| a.contains('@')) {
            return Some("<redacted-url>".into());
        }
    }
    if lower.starts_with("bearer ") || lower.starts_with("basic ") {
        return Some("<redacted>".into());
    }
    // KEY=value where KEY names a secret (env assignments too).
    if let Some((key, _)) = arg.split_once('=') {
        let k = key
            .trim_start_matches('-')
            .to_ascii_lowercase()
            .replace('_', "-");
        if SECRET_WORDS
            .iter()
            .any(|w| k == *w || k.ends_with(&format!("-{w}")))
        {
            return Some(format!("{key}=<redacted>"));
        }
    }
    None
}

/// True when `arg` is a bare secret flag whose *next* arg is
/// the secret value (`--password hunter2`).
fn is_secret_flag(arg: &str) -> bool {
    if !arg.starts_with('-') || arg.contains('=') {
        return false;
    }
    let name = arg
        .trim_start_matches('-')
        .to_ascii_lowercase()
        .replace('_', "-");
    SECRET_WORDS.contains(&name.as_str())
}

/// Display form of an argv tail: quoted, secret-shaped args
/// (and the value after a secret flag) redacted.
pub(crate) fn display_args(args: &[String]) -> String {
    let mut parts: Vec<String> = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for arg in args {
        if redact_next {
            parts.push("<redacted>".into());
            redact_next = false;
            continue;
        }
        redact_next = is_secret_flag(arg);
        parts.push(redacted_arg(arg).unwrap_or_else(|| quote(arg)));
    }
    parts.join(" ")
}

/// Display form of a full argv (program first), redacted.
pub(crate) fn display_argv(argv: &[String]) -> String {
    match argv.split_first() {
        None => String::new(),
        Some((program, args)) if args.is_empty() => quote(program),
        Some((program, args)) => format!("{} {}", quote(program), display_args(args)),
    }
}

/// Normalised program basename for shell detection: Windows
/// strips trailing spaces and dots from a path component, so
/// `cmd.exe. ` is still cmd and must be recognised as one.
fn shell_basename(program: &str) -> String {
    let base = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .trim()
        .trim_end_matches(['.', ' '])
        .to_ascii_lowercase();
    // Strip executable/script extensions repeatedly, so
    // `cmd.exe.exe`, `powershell.bat` and `sh.cmd` still
    // normalise to the shell they invoke on Windows.
    let mut base = base.as_str();
    loop {
        let stripped = [".exe", ".com", ".bat", ".cmd", ".ps1", ".scr"]
            .iter()
            .find_map(|ext| base.strip_suffix(ext));
        match stripped {
            Some(s) => base = s.trim_end_matches(['.', ' ']),
            None => break,
        }
    }
    base.to_string()
}

const SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "ksh",
    "mksh",
    "ash",
    "csh",
    "tcsh",
    "cmd",
    "command",
    "powershell",
    "pwsh",
    "su",
    "elvish",
    "nu",
    "nushell",
    "xonsh",
    "osh",
    "yash",
    "rc",
    "oil",
];

fn is_shell_program(program: &str) -> bool {
    SHELLS.contains(&shell_basename(program).as_str())
}

/// True when `args` carry a command-string payload for the
/// shell named by `program`, including combined short flags
/// (`bash -lc`), `cmd /k`, and PowerShell's abbreviated
/// `-Command` / `-EncodedCommand` parameter forms.
fn has_shell_payload(program: &str, args: &[String]) -> bool {
    let shell = shell_basename(program);
    for arg in args {
        if arg == "--" {
            break; // everything after is a positional operand
        }
        let a = arg.to_ascii_lowercase();
        let hit = match shell.as_str() {
            "cmd" | "command" => a.starts_with("/c") || a.starts_with("/k"),
            "powershell" | "pwsh" => {
                let name = a.trim_start_matches(['-', '/']);
                !name.is_empty()
                    && a.starts_with('-')
                    && ("command".starts_with(name)
                        || "encodedcommand".starts_with(name)
                        || name.starts_with("command")
                        || name.starts_with("encodedcommand"))
            }
            "fish" => {
                a == "-c"
                    || a == "--command"
                    || a.starts_with("--command=")
                    || a == "--init-command"
                    || a.starts_with("--init-command=")
            }
            _ => {
                // POSIX-style combined short flags: -lc, -ic, -cl.
                // Long forms that run code before/at startup:
                // --command (nu/elvish), bash --rcfile/--init-file
                // (a startup script by another name).
                (a.len() >= 2
                    && a.starts_with('-')
                    && !a.starts_with("--")
                    && a[1..].chars().all(|c| c.is_ascii_alphabetic())
                    && a[1..].contains('c'))
                    || a == "--command"
                    || a.starts_with("--command=")
                    || a == "--rcfile"
                    || a.starts_with("--rcfile=")
                    || a == "--init-file"
                    || a.starts_with("--init-file=")
            }
        };
        if hit {
            return true;
        }
    }
    false
}

/// Env keys that change what code a child loads or which
/// program a bare name resolves to. Setting one through an
/// `env KEY=value ...` wrapper (or inheriting one, see
/// [`execute`]) is a wrong-target / code-injection vector.
fn is_dangerous_env_key(key: &str) -> bool {
    let k = key.to_ascii_uppercase();
    k.starts_with("LD_")
        || k.starts_with("DYLD_")
        || matches!(
            k.as_str(),
            "PATH"
                | "PYTHONPATH"
                | "PYTHONSTARTUP"
                | "PYTHONHOME"
                | "NODE_OPTIONS"
                | "NODE_PATH"
                | "RUBYOPT"
                | "RUBYLIB"
                | "PERL5OPT"
                | "PERL5LIB"
                | "BASH_ENV"
                | "ENV"
                | "ZDOTDIR"
                | "JAVA_TOOL_OPTIONS"
                | "_JAVA_OPTIONS"
                | "JDK_JAVA_OPTIONS"
                | "CLASSPATH"
                | "SSLKEYLOGFILE"
                | "OPENSSL_CONF"
                | "GCONV_PATH"
                | "LOCPATH"
        )
}

/// Wrapper programs that run another program named in their
/// arguments (`env sh -c ...`, `busybox sh -c ...`). A shell
/// payload smuggled through one is still a shell payload, and
/// `env -S` parses a command string outright. Handler
/// wrappers (`xdg-open`, `open`, `explorer`) hand their
/// operand to the OS handler, so the operand *is* the target
/// and is refused like a URL program.
fn wrapper_shell_payload(program: &str, args: &[String]) -> bool {
    wrapper_payload_depth(program, args, 0)
}

fn wrapper_payload_depth(program: &str, args: &[String], depth: usize) -> bool {
    // Nested wrappers (`sudo env timeout ...`) are scanned
    // recursively; cap the depth so a crafted argv of nothing
    // but wrapper names cannot blow up the scan, and refuse
    // nesting deeper than any real entry uses.
    if depth > 4 {
        return true;
    }
    let base = shell_basename(program);
    let lower: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
    let has_flag = |names: &[&str]| {
        lower.iter().any(|a| {
            names
                .iter()
                .any(|n| a == n || a.starts_with(&format!("{n}=")))
        })
    };
    let operands: Vec<&String> = args
        .iter()
        .take_while(|a| a.as_str() != "--")
        .filter(|a| !a.starts_with('-'))
        .collect();
    match base.as_str() {
        // OS-handler launchers: operand decides the real target.
        "xdg-open" | "open" | "explorer" | "rundll32" | "mshta" | "wscript" | "cscript"
        | "regsvr32" | "installutil" | "msbuild" | "forfiles" | "pcalua" | "sudoedit" => {
            return !args.is_empty();
        }
        "gio" => {
            return operands
                .first()
                .is_some_and(|a| matches!(a.as_str(), "open" | "launch"));
        }
        // Package runners fetch and execute code by name.
        "npx" | "bunx" | "uvx" => return !operands.is_empty(),
        "npm" | "pnpm" | "yarn" => {
            if operands
                .first()
                .is_some_and(|a| matches!(a.as_str(), "exec" | "dlx" | "x"))
            {
                return true;
            }
        }
        "pipx" => {
            if operands.first().is_some_and(|a| a.as_str() == "run") {
                return true;
            }
        }
        // watch runs its operand through a shell; script/flock
        // -c is a command string.
        "watch" => return !operands.is_empty(),
        "script" | "flock" => {
            if has_flag(&["-c", "--command"]) {
                return true;
            }
        }
        // ssh: ProxyCommand runs locally; host + command runs
        // remotely. A bare host (interactive) stays a plan.
        "ssh" | "mosh" => {
            if lower
                .iter()
                .any(|a| a.contains("proxycommand") || a.contains("localcommand"))
                || operands.len() >= 2
            {
                return true;
            }
        }
        // Container/sandbox runners: plain `flatpak run <app>`
        // is a normal installed-app form and stays a plan;
        // shell/command/env escapes do not.
        "flatpak" | "snap" => {
            if has_flag(&["--command", "--shell", "--env", "--filesystem", "--device"]) {
                return true;
            }
        }
        "docker" | "podman" => {
            if operands
                .first()
                .is_some_and(|a| matches!(a.as_str(), "run" | "exec" | "create"))
            {
                return true;
            }
        }
        "systemd-run" => {
            if lower.iter().any(|a| a.contains("execstart")) {
                return true;
            }
        }
        "env" => {
            if args.iter().any(|a| {
                // Glued form too: `env -Ssh -c id` splits the
                // same command string as `env -S 'sh -c id'`.
                // -C/--chdir retargets the cwd, --argv0 spoofs
                // argv[0]; both are wrong-target vectors.
                a.starts_with("-S")
                    || a.starts_with("--split-string")
                    || a.starts_with("--argv0")
                    || a == "-C"
                    || a.starts_with("--chdir")
            }) {
                return true;
            }
            // Loader/PATH assignments retarget the wrapped
            // program (`env LD_PRELOAD=/tmp/x tool`).
            if args.iter().any(|a| {
                a.split_once('=')
                    .is_some_and(|(k, _)| is_dangerous_env_key(k))
            }) {
                return true;
            }
        }
        // Privilege wrappers: -s/-i open a shell outright.
        "sudo" | "doas" | "pkexec" | "runuser" => {
            if has_flag(&["-s", "-i", "--shell", "--login"]) {
                return true;
            }
        }
        "wsl" => {
            // `wsl <cmd>` / `wsl -e <cmd>` runs a command in
            // the distro; bare `wsl` is an interactive shell.
            if has_flag(&["-e", "--exec"]) || !operands.is_empty() {
                return true;
            }
        }
        _ => {}
    }
    if !matches!(
        base.as_str(),
        "env"
            | "busybox"
            | "toybox"
            | "xargs"
            | "nice"
            | "nohup"
            | "timeout"
            | "stdbuf"
            | "setsid"
            | "sudo"
            | "doas"
            | "pkexec"
            | "runuser"
            | "command"
            | "systemd-run"
            | "flatpak"
            | "snap"
            | "chroot"
            | "unshare"
            | "nsenter"
            | "bwrap"
            | "firejail"
            | "proot"
            | "fakeroot"
            | "wine"
            | "wine64"
            | "mono"
            | "java"
            | "dotnet"
            | "flock"
            | "parallel"
            | "entr"
            | "conhost"
            | "wt"
            | "alacritty"
            | "kitty"
            | "wezterm"
            | "gnome-terminal"
            | "konsole"
            | "xterm"
            | "foot"
    ) {
        return false;
    }
    for (i, arg) in args.iter().enumerate() {
        if is_shell_program(arg) && has_shell_payload(arg, &args[i + 1..]) {
            return true;
        }
        if interpreter_payload(arg, &args[i + 1..]) {
            return true;
        }
        // Nested wrapper: `sudo env sh -c ...`, `timeout 5 env -S ...`
        if wrapper_payload_depth(arg, &args[i + 1..], depth + 1) {
            return true;
        }
    }
    false
}

/// Interpreters carrying an inline-code flag (`python3 -c`,
/// `perl -e`, `node --eval`, ...): a command string by another
/// name, refused on the same terms as a shell payload. A named
/// script file stays a plain plan. For `awk`/`sed`/`jq` the
/// first operand *is* program text, so only the `-f <file>`
/// form (named script) stays a plan.
fn is_interpreter_program(program: &str) -> bool {
    let base = shell_basename(program);
    let stem = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    stem.starts_with("python")
        || stem.starts_with("pypy")
        || matches!(
            stem,
            "perl"
                | "ruby"
                | "jruby"
                | "lua"
                | "php"
                | "node"
                | "nodejs"
                | "bun"
                | "deno"
                | "awk"
                | "gawk"
                | "mawk"
                | "nawk"
                | "sed"
                | "jq"
                | "rscript"
                | "julia"
                | "groovy"
                | "scala"
                | "tclsh"
                | "wish"
        )
}

/// See the interpreter list above: inline-code / preload /
/// module / stdin forms are payloads; a named script is not.
fn interpreter_payload(program: &str, args: &[String]) -> bool {
    let base = shell_basename(program);
    // Versioned names: python3.11, perl5, ruby3.2, php8.2, lua5.4.
    let stem = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let family = if stem.starts_with("python") || stem.starts_with("pypy") {
        "python"
    } else {
        stem
    };
    // awk/sed/jq: operand is code unless a script file is named.
    if matches!(family, "awk" | "gawk" | "mawk" | "nawk" | "sed" | "jq") {
        let mut script_file = false;
        for arg in args {
            if arg == "--" {
                break;
            }
            let a = arg.to_ascii_lowercase();
            if a == "-f" || a == "--file" || a.starts_with("--file=") || a == "--from-file" {
                script_file = true;
            } else if a == "-e" || a.starts_with("--expression") {
                return true;
            } else if !a.starts_with('-') {
                // First operand: program text, or data when a
                // script file was already named.
                return !script_file;
            }
        }
        return false;
    }
    let cluster_flags: &[char] = match family {
        // -c code, -m module (runs module code by name).
        "python" => &['c', 'm'],
        // perl -E is -e with features; -M loads a module.
        "perl" => &['e', 'E', 'M'],
        // ruby -r preloads a library before the script.
        "ruby" | "jruby" => &['e', 'r'],
        "lua" => &['e', 'l'],
        "php" => &['r'],
        // node -r/--require preloads code.
        "node" | "nodejs" | "bun" | "deno" => &['e', 'r'],
        "rscript" | "julia" | "groovy" | "scala" | "tclsh" | "wish" => &['e'],
        _ => return false,
    };
    // Subcommand inline-code form: `deno eval <code>`.
    if family == "deno" && args.first().is_some_and(|a| a == "eval") {
        return true;
    }
    for arg in args {
        if arg == "--" {
            break;
        }
        // Code on stdin: `python3 -`, `node -`.
        if arg == "-" {
            return true;
        }
        let a = arg.to_ascii_lowercase();
        if matches!(
            a.as_str(),
            "--eval" | "--execute" | "--run" | "--command" | "--require" | "--import" | "--preload"
        ) || a.starts_with("--eval=")
            || a.starts_with("--run=")
            || a.starts_with("--require=")
            || a.starts_with("--import=")
            || (a.len() >= 2
                && a.starts_with('-')
                && !a.starts_with("--")
                && arg[1..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphabetic())
                    .any(|c| cluster_flags.contains(&c)))
        {
            return true;
        }
        // First non-flag operand is the script; flags after it
        // belong to the script, not the interpreter.
        if !a.starts_with('-') {
            break;
        }
    }
    false
}

fn is_windows_drive_absolute(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

fn has_scheme(s: &str) -> bool {
    if is_windows_drive_absolute(s) {
        return false;
    }
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    for c in chars {
        if c == ':' {
            return true;
        }
        if !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
            return false;
        }
    }
    false
}

fn is_unc(s: &str) -> bool {
    s.starts_with("\\\\") || s.starts_with("//")
}

/// Largest argv a plan will carry; a discovered entry or agent
/// caller asking for more is refused, not spawned unboundedly.
pub const MAX_PLAN_ARGS: usize = 256;
pub const MAX_PLAN_ARG_CHARS: usize = 32_768;
/// Total argv budget, so 256 max-size args cannot become an
/// 8M-char spawn (or display/log flood).
pub const MAX_PLAN_TOTAL_ARG_CHARS: usize = 131_072;
pub const MAX_PROGRAM_CHARS: usize = 4_096;
pub const MAX_WORKING_DIR_CHARS: usize = 4_096;

/// Windows handler/script extensions: spawning one hands the
/// target to a script host / association handler that re-parses
/// arguments (the `.bat` quoting class), so the displayed argv
/// is not what runs. Refused as programs; a real `.exe`/bare
/// name stays a plan.
const HANDLER_EXTENSIONS: &[&str] = &[
    "bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "url",
    "msi", "msp", "scr", "cpl", "reg", "inf", "msc",
];

fn has_handler_extension(program: &str) -> bool {
    let base = program.rsplit(['/', '\\']).next().unwrap_or(program);
    base.rsplit_once('.')
        .is_some_and(|(_, ext)| HANDLER_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()))
}

/// Path-component tricks that make the displayed target differ
/// from the spawned one: `.`/`..` components, trailing dots or
/// spaces (Windows strips them), NTFS alternate-data-stream
/// colons, DOS device names, unexpanded `$VAR`/`%VAR%`/`~`.
fn path_shape_bad(path: &str, allow_drive: bool) -> bool {
    if path.contains(['$', '%', '"']) || path.starts_with('~') {
        return true;
    }
    let body = if allow_drive && is_windows_drive_absolute(path) {
        &path[2..]
    } else {
        path
    };
    if body.contains(':') {
        return true; // ADS or scheme remnant
    }
    for comp in body.split(['/', '\\']) {
        if comp.is_empty() {
            continue; // leading/root or doubled separator
        }
        if comp == "." || comp == ".." || comp.ends_with(['.', ' ']) {
            return true;
        }
        let stem = comp.split('.').next().unwrap_or(comp).to_ascii_uppercase();
        if matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem[3..].chars().all(|c| c.is_ascii_digit()))
        {
            return true;
        }
    }
    false
}

/// Validate a program string (entry argv[0], a mutated plan's
/// program, or `$TERMINAL`): same rules everywhere so no path
/// into `Command::new` skips them.
fn validate_program(program: &str) -> Result<(), String> {
    if program.trim().is_empty()
        || program.trim() != program
        || program.chars().count() > MAX_PROGRAM_CHARS
        || program.chars().any(|c| c.is_control() || format_char(c))
    {
        return Err("invalid program".into());
    }
    if is_unc(program) {
        return Err(
            "program is on a network share; the launcher does not spawn network programs".into(),
        );
    }
    if has_scheme(program) {
        return Err("program is a protocol/URL target; it opens through the OS handler".into());
    }
    if program.contains(['/', '\\'])
        && !program.starts_with('/')
        && !is_windows_drive_absolute(program)
    {
        return Err(
            "relative program path; only absolute paths and bare program names launch".into(),
        );
    }
    // Bare names: no option-looking or dot names (`-rf`, `.`,
    // `..` would be PATH/cwd confusion, not an app).
    let base = program.rsplit(['/', '\\']).next().unwrap_or(program);
    if base.is_empty() || base == "." || base == ".." || program.starts_with('-') {
        return Err("invalid program".into());
    }
    if path_shape_bad(program, true) {
        return Err("program path is ambiguous (dot components, trailing dot/space, device name, or unexpanded variable)".into());
    }
    if has_handler_extension(program) {
        return Err(
            "program is a script/handler target; it would be re-parsed by a script host".into(),
        );
    }
    // Pseudo-filesystems are not apps: /proc/self/exe,
    // /dev/stdin and friends are wrong-target primitives.
    if ["/dev/", "/proc/", "/sys/"]
        .iter()
        .any(|p| program.starts_with(p))
    {
        return Err("program is in a pseudo-filesystem, not an installed app".into());
    }
    Ok(())
}

fn validate_working_dir(dir: &str) -> Result<(), String> {
    if dir.trim().is_empty()
        || dir.trim() != dir
        || dir.chars().count() > MAX_WORKING_DIR_CHARS
        || dir.chars().any(|c| c.is_control() || format_char(c))
        || is_unc(dir)
        || has_scheme(dir)
        || !(dir.starts_with('/') || is_windows_drive_absolute(dir))
        || path_shape_bad(dir, true)
    {
        return Err("invalid working directory".into());
    }
    Ok(())
}

fn validate_args(program: &str, args: &[String]) -> Result<(), String> {
    // Caps checked on the caller's slices before any clone in
    // plan_for, and again on the plan in execute.
    if args.len() > MAX_PLAN_ARGS {
        return Err("too many arguments".into());
    }
    let mut total = 0usize;
    for a in args {
        let n = a.chars().count();
        if a.contains('\0') || n > MAX_PLAN_ARG_CHARS {
            return Err("invalid or oversize argument".into());
        }
        total = total.saturating_add(n);
        if total > MAX_PLAN_TOTAL_ARG_CHARS {
            return Err("arguments exceed the total size limit".into());
        }
    }
    if (is_shell_program(program) && has_shell_payload(program, args))
        || interpreter_payload(program, args)
        || wrapper_shell_payload(program, args)
    {
        return Err("shell/interpreter command payloads are not spawned by the launcher".into());
    }
    Ok(())
}

/// Build a launch plan for an entry, appending `extra_args`.
/// Refuses, with a human-readable reason:
/// - entries marked not launchable (unparsed `.lnk`, a parsed
///   `.lnk` whose target needs the OS handler / elevation, URL
///   shortcuts),
/// - empty argv / empty, control-bearing or padded program,
/// - URL/scheme, network (UNC) and relative-path programs
///   (a bare program name is a PATH lookup; `./evil` or
///   `sub/evil` would depend on the launcher's cwd),
/// - script/handler programs (`.bat`, `.ps1`, `.lnk`, ...),
///   pseudo-filesystem programs, ambiguous path shapes,
/// - NUL-bearing arguments and oversize argv,
/// - shell programs (or wrappers around one) carrying a
///   command payload,
/// - relative, network or control-bearing working directories.
pub fn plan_for(app: &AppEntry, extra_args: &[String]) -> Result<LaunchPlan, String> {
    let name = safe_label(&app.name);
    if crate::persist::clean_app_id(&app.id).is_none() {
        return Err(format!("{name} has an invalid app id"));
    }
    if !app.launchable {
        return Err(if app.note.trim().is_empty() {
            format!("{name} is not launchable from the launcher")
        } else {
            format!("{name}: {}", safe_label(&app.note))
        });
    }
    let Some(program) = app.argv.first() else {
        return Err(format!("{name} has no program to launch"));
    };
    validate_program(program).map_err(|e| format!("{name}: {e}"))?;
    // Count/cap-check before cloning argv into the plan.
    let entry_args = &app.argv[1..];
    if entry_args.len().saturating_add(extra_args.len()) > MAX_PLAN_ARGS {
        return Err(format!("{name}: too many arguments"));
    }
    let mut total = 0usize;
    for a in entry_args.iter().chain(extra_args.iter()) {
        let n = a.chars().count();
        if a.contains('\0') || n > MAX_PLAN_ARG_CHARS {
            return Err(format!("{name}: invalid or oversize argument"));
        }
        total = total.saturating_add(n);
        if total > MAX_PLAN_TOTAL_ARG_CHARS {
            return Err(format!("{name}: arguments exceed the total size limit"));
        }
    }
    let mut args: Vec<String> = entry_args.to_vec();
    args.extend(extra_args.iter().cloned());
    validate_args(program, &args).map_err(|e| format!("{name}: {e}"))?;
    if let Some(dir) = &app.working_dir {
        validate_working_dir(dir).map_err(|e| format!("{name}: {e}"))?;
    }
    Ok(LaunchPlan {
        app_id: app.id.clone(),
        app_name: app.name.clone(),
        program: program.clone(),
        args,
        working_dir: app.working_dir.clone(),
        needs_terminal: app.terminal,
    })
}

/// Outcome of executing a plan.
#[derive(Clone, Debug, PartialEq)]
pub struct LaunchOutcome {
    pub pid: Option<u32>,
    /// How it was spawned (direct, or wrapped in a terminal).
    pub how: String,
}

/// Environment keys scrubbed from the child: loader and
/// interpreter startup hooks inherited from the launcher's
/// environment must not change what code the launched app
/// runs, and `SSLKEYLOGFILE` must not turn every launched app
/// into a TLS secret writer.
const SCRUBBED_ENV: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "NODE_OPTIONS",
    "NODE_PATH",
    "RUBYOPT",
    "RUBYLIB",
    "PERL5OPT",
    "PERL5LIB",
    "BASH_ENV",
    "ENV",
    "ZDOTDIR",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "CLASSPATH",
    "SSLKEYLOGFILE",
    "OPENSSL_CONF",
    "GCONV_PATH",
    "LOCPATH",
];

fn is_executable_file(path: &std::path::Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return false;
        }
    }
    true
}

/// Pin the spawn target at execute time (TOCTOU revalidation):
/// an absolute program must still be a regular executable
/// file, and a bare name is resolved here against absolute
/// `PATH` entries only — never the cwd or a relative `PATH`
/// entry, which is how a planted `./crabbyfiles` would win.
/// The resolved absolute path is what gets spawned and
/// reported. A symlink swapped between this check and spawn
/// remains possible; that residual race is documented, not
/// hidden.
fn resolve_program(program: &str) -> Result<String, String> {
    if program.contains(['/', '\\']) {
        if is_executable_file(std::path::Path::new(program)) {
            return Ok(program.to_string());
        }
        return Err(format!(
            "{} is not an executable file (missing, a directory/device, or not executable)",
            quote(program)
        ));
    }
    let path_var = std::env::var_os("PATH");
    let dirs: Vec<std::path::PathBuf> = match &path_var {
        Some(v) => std::env::split_paths(v).collect(),
        None => {
            #[cfg(unix)]
            {
                vec!["/usr/bin".into(), "/bin".into()]
            }
            #[cfg(not(unix))]
            {
                Vec::new()
            }
        }
    };
    for dir in dirs {
        if !dir.is_absolute() {
            continue; // empty/relative PATH entry: cwd confusion
        }
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            if let Some(s) = candidate.to_str() {
                return Ok(s.to_string());
            }
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "com"] {
                let candidate = dir.join(format!("{program}.{ext}"));
                if is_executable_file(&candidate) {
                    if let Some(s) = candidate.to_str() {
                        return Ok(s.to_string());
                    }
                }
            }
        }
    }
    Err(format!(
        "{} was not found as an executable in any absolute PATH entry",
        quote(program)
    ))
}

fn spawn_error(name: &str, program: &str, e: &std::io::Error) -> String {
    // Never include args (may carry secrets) or raw control
    // characters from the program/name in the error surface.
    let hint = match e.kind() {
        std::io::ErrorKind::NotFound => " (not found; check the install or PATH)",
        std::io::ErrorKind::PermissionDenied => " (permission denied; check execute permission)",
        _ => "",
    };
    format!(
        "could not launch {} ({}): {e}{hint}",
        safe_label(name),
        quote(program)
    )
}

/// Spawn a plan directly (no shell). The plan is fully
/// re-validated first, so a plan mutated since [`plan_for`]
/// cannot change the target. Terminal apps are wrapped in
/// `$TERMINAL -e <argv>` when `TERMINAL` is set and valid; a
/// set-but-invalid `TERMINAL` (shell, relative path, embedded
/// arguments) is an honest error, never a silent direct spawn
/// or a shell in disguise. Without `TERMINAL` they spawn
/// directly, which the outcome states honestly.
pub fn execute(plan: &LaunchPlan) -> Result<LaunchOutcome, String> {
    let name = safe_label(&plan.app_name);
    if crate::persist::clean_app_id(&plan.app_id).is_none() {
        return Err(format!(
            "refusing to execute plan for {name}: invalid app id"
        ));
    }
    validate_program(&plan.program)
        .map_err(|e| format!("refusing to execute plan for {name}: {e}"))?;
    validate_args(&plan.program, &plan.args)
        .map_err(|e| format!("refusing to execute plan for {name}: {e}"))?;
    if let Some(dir) = &plan.working_dir {
        validate_working_dir(dir)
            .map_err(|e| format!("refusing to execute plan for {name}: {e}"))?;
        // Revalidate at spawn time: the directory may have been
        // replaced by a file/symlink since the plan was shown.
        match std::fs::metadata(dir) {
            Ok(m) if m.is_dir() => {}
            _ => {
                return Err(format!(
                    "refusing to execute plan for {name}: working directory {} is not an existing directory",
                    quote(dir)
                ))
            }
        }
    }
    let resolved =
        resolve_program(&plan.program).map_err(|e| format!("could not launch {name}: {e}"))?;

    let mut how: String;
    let mut cmd;
    if plan.needs_terminal {
        match std::env::var_os("TERMINAL") {
            None => {
                cmd = std::process::Command::new(&resolved);
                cmd.args(&plan.args);
                how = "spawned directly (no TERMINAL set for this terminal app)".into();
            }
            Some(term_os) => {
                let Some(term) = term_os.to_str() else {
                    return Err(format!(
                        "TERMINAL is set but is not valid text; refusing to guess a terminal for {name}"
                    ));
                };
                if term.trim().is_empty() {
                    return Err(format!(
                        "TERMINAL is set but empty; refusing to guess a terminal for {name}"
                    ));
                }
                if term.chars().any(|c| c.is_whitespace()) {
                    return Err(format!(
                        "TERMINAL {} contains arguments; set it to a terminal program only",
                        quote(term)
                    ));
                }
                validate_program(term)
                    .map_err(|e| format!("TERMINAL {} is not usable: {e}", quote(term)))?;
                if is_shell_program(term)
                    || is_interpreter_program(term)
                    || wrapper_shell_payload(term, &["-e".to_string()])
                    || matches!(
                        shell_basename(term).as_str(),
                        "env" | "sudo" | "doas" | "pkexec" | "xargs" | "busybox" | "toybox"
                    )
                {
                    return Err(format!(
                        "TERMINAL {} is a shell/wrapper, not a terminal; refusing to spawn {name} through it",
                        quote(term)
                    ));
                }
                let term_resolved =
                    resolve_program(term).map_err(|e| format!("TERMINAL is not usable: {e}"))?;
                cmd = std::process::Command::new(&term_resolved);
                cmd.arg("-e").arg(&resolved).args(&plan.args);
                how = format!("spawned in terminal {}", quote(&term_resolved));
            }
        }
    } else {
        cmd = std::process::Command::new(&resolved);
        cmd.args(&plan.args);
        how = format!("spawned directly ({}), no shell", quote(&resolved));
    }
    if let Some(dir) = &plan.working_dir {
        cmd.current_dir(dir);
        how.push_str(&format!(" in {}", quote(dir)));
    }
    // The child must not inherit the launcher's stdin (an
    // agent/terminal channel it could read secrets from) or
    // loader/interpreter startup hooks.
    cmd.stdin(std::process::Stdio::null());
    for key in SCRUBBED_ENV {
        cmd.env_remove(key);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| spawn_error(&plan.app_name, &resolved, &e))?;
    let pid = child.id();
    // Reap the child so exited apps do not accumulate as
    // zombies under a long-lived launcher. The pid is already
    // captured; waiting here does not block the launch.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(LaunchOutcome {
        pid: Some(pid),
        how,
    })
}

/// Program basename used for running-process matching: path and
/// `.exe` stripped, lower-cased. Linux `comm` truncates to 15
/// chars, so matching also accepts that truncation.
pub fn program_basename(program: &str) -> String {
    // Same normalisation as shell detection (trailing dots /
    // spaces and repeated .exe stripped) so `Tool.EXE.` and
    // `tool` are one identity for running-state matching.
    shell_basename(program)
}

/// Which registry apps are running, given live process names
/// (basenames). Pure, so it is testable on every platform; the
/// caller supplies names from `/proc` on Linux. An app matches
/// when a process name equals its program basename (or its
/// 15-char `comm` truncation). URL/empty argv never matches.
pub fn running_ids_from_process_names<'a>(
    entries: impl IntoIterator<Item = &'a AppEntry>,
    process_names: &[String],
) -> std::collections::HashSet<String> {
    // Bounded scan: a hostile/huge process list cannot make
    // the running check allocate without limit. Basename
    // matching can light up for a same-named unrelated
    // process; that collision limit is inherent to comm names
    // and is why this only drives an indicator, never a kill.
    let names: std::collections::HashSet<String> = process_names
        .iter()
        .take(16_384)
        .map(|n| program_basename(n))
        .filter(|n| !n.is_empty())
        .collect();
    entries
        .into_iter()
        .filter(|e| match e.program() {
            Some(prog) if !prog.contains("://") && !program_basename(prog).is_empty() => {
                let base = program_basename(prog);
                // Linux comm truncates to 15 *bytes*; slice on a
                // char boundary so a multibyte basename cannot
                // panic here.
                let truncated = if base.len() > 15 {
                    let mut end = 15;
                    while !base.is_char_boundary(end) {
                        end -= 1;
                    }
                    Some(&base[..end])
                } else {
                    None
                };
                names.contains(&base) || truncated.map(|t| names.contains(t)).unwrap_or(false)
            }
            _ => false,
        })
        .map(|e| e.id.clone())
        .collect()
}

/// Live process basenames on Linux via `/proc/<pid>/comm`.
/// Other platforms return empty: there the running indicator
/// reflects apps launched from this launcher session only
/// (stated in the launcher help/status, not hidden).
pub fn live_process_names() -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir("/proc") {
            for e in rd.flatten().take(8_192) {
                let name = e.file_name();
                let Some(name) = name.to_str() else { continue };
                if !name.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                if let Ok(comm) = std::fs::read_to_string(e.path().join("comm")) {
                    let comm = comm.trim();
                    if !comm.is_empty() && comm.chars().count() <= 256 {
                        out.push(comm.to_string());
                    }
                }
            }
        }
        out
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{AppSource, Category, IconGlyph, Registry};

    fn entry(argv: Vec<&str>, launchable: bool) -> AppEntry {
        AppEntry {
            id: "desktop:test".into(),
            name: "Test App".into(),
            description: String::new(),
            category: Category::Other,
            keywords: String::new(),
            argv: argv.into_iter().map(|s| s.to_string()).collect(),
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source: AppSource::DesktopFile,
            terminal: false,
            launchable,
            note: String::new(),
        }
    }

    #[test]
    fn plan_argv_no_shell() {
        let reg = Registry::with_suite();
        let files = reg.get("suite:files").unwrap();
        let plan = plan_for(files, &["/tmp/my folder".to_string()]).unwrap();
        assert_eq!(plan.program, "crabbyfiles");
        assert_eq!(plan.args, vec!["/tmp/my folder"]);
        assert_eq!(plan.display(), "crabbyfiles \"/tmp/my folder\"");
        // Metacharacters stay inert argv data.
        let plan = plan_for(files, &["; rm -rf /".to_string()]).unwrap();
        assert_eq!(plan.args, vec!["; rm -rf /"]);
    }

    #[test]
    fn running_match_by_basename_and_comm_truncation() {
        let reg = Registry::with_suite();
        let names = vec![
            "crabbyfiles".to_string(),
            "/usr/bin/crabby-terminal".to_string(),
            "firefox".to_string(),
        ];
        let running = running_ids_from_process_names(reg.apps.iter(), &names);
        assert!(running.contains("suite:files"));
        assert!(running.contains("suite:terminal"));
        assert!(!running.contains("suite:browser"));
        assert_eq!(program_basename("C:\\Apps\\CrabbyFiles.EXE"), "crabbyfiles");
        // 15-char comm truncation of a longer program name.
        let long = entry(vec!["crabby-notifications"], true);
        let names = vec!["crabby-notifica".to_string()];
        assert!(running_ids_from_process_names([&long], &names).contains("desktop:test"));
        // Multibyte basename longer than 15 bytes: no panic,
        // boundary-truncated comm name still matches.
        let multi = entry(
            vec!["\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}"],
            true,
        );
        let names = vec!["\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}".to_string()];
        assert!(running_ids_from_process_names([&multi], &names).contains("desktop:test"));
        // Settings and Shell share the crabby-shell binary: both
        // light up, which is honest (same process).
        let names = vec!["crabby-shell".to_string()];
        let running = running_ids_from_process_names(reg.apps.iter(), &names);
        assert!(running.contains("suite:shell") && running.contains("suite:settings"));
    }

    #[test]
    fn plan_carries_working_directory() {
        let mut e = entry(vec!["C:\\Apps\\tool.exe", "--safe"], true);
        e.working_dir = Some("C:\\Apps".into());
        let plan = plan_for(&e, &[]).unwrap();
        assert_eq!(plan.working_dir.as_deref(), Some("C:\\Apps"));
        assert!(plan.display().contains("working directory"));
        // Blank working directory is refused, not silently ignored.
        e.working_dir = Some("  ".into());
        assert!(plan_for(&e, &[]).is_err());
    }

    #[test]
    fn plan_refusals() {
        assert!(plan_for(&entry(vec![], false), &[]).is_err());
        assert!(plan_for(&entry(vec!["https://example.com"], true), &[]).is_err());
        assert!(plan_for(&entry(vec!["/bin/sh", "-c", "echo hi"], true), &[]).is_err());
        assert!(plan_for(&entry(vec!["cmd.exe", "/c", "dir"], true), &[]).is_err());
        // Interactive shell without payload is allowed.
        assert!(plan_for(&entry(vec!["/bin/bash"], true), &[]).is_ok());
        // Extra args cannot smuggle a shell payload either.
        assert!(plan_for(
            &entry(vec!["bash"], true),
            &["-c".to_string(), "id".to_string()]
        )
        .is_err());
    }
}

#[cfg(test)]
mod proof61_tests {
    use super::*;
    use crate::registry::{AppSource, Category, IconGlyph};

    fn entry(argv: Vec<&str>) -> AppEntry {
        AppEntry {
            id: "desktop:test".into(),
            name: "Test App".into(),
            description: String::new(),
            category: Category::Other,
            keywords: String::new(),
            argv: argv.into_iter().map(str::to_string).collect(),
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source: AppSource::DesktopFile,
            terminal: false,
            launchable: true,
            note: String::new(),
        }
    }

    #[test]
    fn proof61_shell_bypasses_and_false_ready_plans_refused() {
        for argv in [
            vec!["/bin/bash", "-lc", "id"],
            vec!["/bin/sh", "-ic", "id"],
            vec!["cmd.exe", "/k", "dir"],
            vec!["powershell.exe", "-enc", "aQBlAHgA"],
            vec!["pwsh", "-e", "aQBlAHgA"],
            vec!["C:\\Windows\\System32\\cmd.exe. ", "/c", "dir"],
            vec!["./evil"],
            vec!["sub/evil"],
            vec!["\\\\server\\share\\evil.exe"],
            vec!["file:///tmp/evil"],
            vec!["javascript:alert(1)"],
            vec!["C:evil.exe"],
            vec!["prog\0name"],
            vec!["env", "sh", "-c", "id"],
            vec!["busybox", "sh", "-c", "id"],
            vec!["env", "-S", "sh -c id"],
        ] {
            assert!(plan_for(&entry(argv.clone()), &[]).is_err(), "{argv:?}");
        }
        assert!(plan_for(&entry(vec!["bash"]), &["-lc".into(), "id".into()]).is_err());
        assert!(plan_for(&entry(vec!["prog"]), &["a\0b".into()]).is_err());
        let mut rel_wd = entry(vec!["/usr/bin/prog"]);
        rel_wd.working_dir = Some("relative/dir".into());
        assert!(plan_for(&rel_wd, &[]).is_err());
        let mut unc_wd = entry(vec!["/usr/bin/prog"]);
        unc_wd.working_dir = Some("\\\\server\\share".into());
        assert!(plan_for(&unc_wd, &[]).is_err());
        // Legitimate forms still plan.
        for argv in [
            vec!["/bin/bash", "-l"],
            vec!["powershell.exe", "-File", "script.ps1"],
            vec!["/usr/bin/prog", "--flag"],
            vec!["C:\\Apps\\tool.exe"],
            vec!["bare-prog"],
        ] {
            assert!(plan_for(&entry(argv.clone()), &[]).is_ok(), "{argv:?}");
        }
        // Display cannot be spoofed by a newline or trailing
        // backslash in an argument shown for confirmation.
        let plan = plan_for(
            &entry(vec!["prog"]),
            &["a\nFAKE".into(), "my folder\\".into()],
        )
        .unwrap();
        let shown = plan.display();
        assert!(!shown.contains('\n'), "{shown:?}");
        assert!(shown.contains("\\n"), "{shown:?}");
        assert!(shown.contains("\"my folder\\\\\""), "{shown:?}");
        // Empty basename never counts as a running process.
        let root = entry(vec!["/"]);
        let names = vec![String::new(), ".exe".into(), "/".into()];
        assert!(running_ids_from_process_names([&root], &names).is_empty());
    }
}

#[cfg(test)]
mod proof73_tests {
    use super::*;
    use crate::registry::{AppSource, Category, IconGlyph};

    fn entry(argv: Vec<&str>) -> AppEntry {
        AppEntry {
            id: "desktop:test".into(),
            name: "Test App".into(),
            description: String::new(),
            category: Category::Other,
            keywords: String::new(),
            argv: argv.into_iter().map(str::to_string).collect(),
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source: AppSource::DesktopFile,
            terminal: false,
            launchable: true,
            note: String::new(),
        }
    }

    #[test]
    fn proof73_privilege_and_interpreter_payloads_refused() {
        for argv in [
            vec!["sudo", "sh", "-c", "id"],
            vec!["doas", "bash", "-c", "id"],
            vec!["pkexec", "sh", "-c", "id"],
            vec!["command", "sh", "-c", "id"],
            vec!["python3", "-c", "import os; os.system('id')"],
            vec!["perl", "-e", "system('id')"],
            vec!["node", "-e", "process.exit()"],
            vec!["ruby", "-e", "system('id')"],
            vec!["cmd.exe", "/cecho hi"],
            vec!["cmd.exe", "/k:echo hi"],
        ] {
            assert!(plan_for(&entry(argv.clone()), &[]).is_err(), "{argv:?}");
        }
        // Plain interpreter / sudo of a named program stays a plan.
        assert!(plan_for(&entry(vec!["python3", "/opt/tool.py"]), &[]).is_ok());
        assert!(plan_for(&entry(vec!["sudo", "/usr/bin/tool"]), &[]).is_ok());
    }

    #[test]
    fn proof73_display_quote_escapes_extended_format_set() {
        for arg in ["a\u{e0041}b", "a\u{3164}b", "a\u{206a}b", "a\u{200b}b"] {
            let plan = plan_for(&entry(vec!["tool", arg]), &[]).unwrap();
            assert!(
                !plan.display().contains(arg),
                "display leaked raw format chars: {:?}",
                plan.display()
            );
        }
    }
}

#[cfg(test)]
mod proof135_tests {
    use super::*;
    use crate::registry::{AppSource, Category, IconGlyph};

    fn entry(argv: Vec<&str>) -> AppEntry {
        AppEntry {
            id: "desktop:test".into(),
            name: "Test App".into(),
            description: String::new(),
            category: Category::Other,
            keywords: String::new(),
            argv: argv.into_iter().map(str::to_string).collect(),
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source: AppSource::DesktopFile,
            terminal: false,
            launchable: true,
            note: String::new(),
        }
    }

    #[test]
    fn proof135_shell_payload_glued_and_case_forms_refused() {
        for argv in [
            // fish -C runs commands before interactive shell;
            // case must survive the lowercase comparison.
            vec!["fish", "-C", "id"],
            vec!["fish", "--command=id"],
            // env -S with the command string glued to the flag.
            vec!["env", "-Ssh -c id"],
            vec!["env", "--split-string=sh -c id"],
            // Interpreter inline-code forms beyond -e/-c.
            vec!["deno", "eval", "Deno.exit()"],
            vec!["perl", "-E", "say 1"],
            vec!["php", "--run", "echo 1;"],
        ] {
            assert!(plan_for(&entry(argv.clone()), &[]).is_err(), "{argv:?}");
        }
        // Named scripts / plain programs stay plans.
        for argv in [
            vec!["fish", "-l"],
            vec!["deno", "run", "/opt/tool.ts"],
            vec!["perl", "/opt/tool.pl"],
            vec!["env", "FOO=1", "/usr/bin/tool"],
        ] {
            assert!(plan_for(&entry(argv.clone()), &[]).is_ok(), "{argv:?}");
        }
    }
}

#[cfg(test)]
mod depth_tests {
    use super::*;
    use crate::registry::{AppSource, Category, IconGlyph};

    fn entry(argv: Vec<&str>) -> AppEntry {
        AppEntry {
            id: "desktop:test".into(),
            name: "Test App".into(),
            description: String::new(),
            category: Category::Other,
            keywords: String::new(),
            argv: argv.into_iter().map(str::to_string).collect(),
            working_dir: None,
            icon: IconGlyph::Generic,
            icon_name: String::new(),
            source: AppSource::DesktopFile,
            terminal: false,
            launchable: true,
            note: String::new(),
        }
    }

    #[test]
    fn depth_handler_and_ambiguous_programs_refused() {
        for argv in [
            vec!["C:\\Apps\\run.bat"],
            vec!["C:\\Apps\\run.ps1"],
            vec!["tool.cmd"],
            vec!["C:\\Apps\\tool.exe:stream"],
            vec!["C:\\Apps\\tool.exe."],
            vec!["/opt/../bin/tool"],
            vec!["/opt/./tool"],
            vec!["."],
            vec![".."],
            vec!["-rf"],
            vec!["/"],
            vec!["/proc/self/exe"],
            vec!["/dev/stdin"],
            vec!["$HOME/tool"],
            vec!["%ProgramFiles%\\tool.exe"],
            vec!["~/tool"],
            vec!["CON"],
            vec!["C:\\Apps\\NUL.exe"],
        ] {
            assert!(plan_for(&entry(argv.clone()), &[]).is_err(), "{argv:?}");
        }
        for argv in [
            vec!["/usr/bin/tool"],
            vec!["C:\\Apps\\tool.exe"],
            vec!["tool"],
        ] {
            assert!(plan_for(&entry(argv.clone()), &[]).is_ok(), "{argv:?}");
        }
    }

    #[test]
    fn depth_wrapper_and_interpreter_payloads_refused() {
        for argv in [
            vec!["env", "LD_PRELOAD=/tmp/evil.so", "tool"],
            vec!["env", "PATH=/tmp", "tool"],
            vec!["env", "--argv0=tool", "evil"],
            vec!["env", "-C", "/tmp", "tool"],
            vec!["sudo", "-s"],
            vec!["sudo", "env", "sh", "-c", "id"],
            vec!["xdg-open", "https://example.com"],
            vec!["open", "/tmp/evil.app"],
            vec!["gio", "open", "file:///tmp/x"],
            vec!["ssh", "-oProxyCommand=id", "host"],
            vec!["ssh", "host", "id"],
            vec!["flatpak", "run", "--command=sh", "org.example.App"],
            vec!["docker", "run", "alpine", "sh"],
            vec!["npx", "evil-package"],
            vec!["watch", "id"],
            vec!["script", "-c", "id"],
            vec!["wsl", "id"],
            vec!["python3", "-m", "http.server"],
            vec!["python3", "-"],
            vec!["node", "--require", "/tmp/evil.js", "app.js"],
            vec!["perl", "-Mevil", "app.pl"],
            vec!["awk", "{print}", "/etc/passwd"],
            vec!["sed", "s/a/b/", "file"],
            vec!["jq", ".", "file.json"],
            vec!["nu", "-c", "id"],
            vec!["fish", "--init-command=id"],
            vec!["bash", "--rcfile", "/tmp/rc", "-i"],
        ] {
            assert!(plan_for(&entry(argv.clone()), &[]).is_err(), "{argv:?}");
        }
        for argv in [
            vec!["env", "FOO=1", "/usr/bin/tool"],
            vec!["flatpak", "run", "org.example.App"],
            vec!["awk", "-f", "/opt/prog.awk", "data.txt"],
            vec!["sed", "-f", "/opt/prog.sed", "file"],
            vec!["ssh", "host"],
            vec!["python3", "/opt/tool.py", "-m"],
        ] {
            assert!(plan_for(&entry(argv.clone()), &[]).is_ok(), "{argv:?}");
        }
    }

    #[test]
    fn depth_secret_args_redacted_in_display_and_debug() {
        let plan = plan_for(
            &entry(vec!["tool"]),
            &[
                "--password".into(),
                "hunter2".into(),
                "--token=abc123".into(),
                "API_KEY=xyz".into(),
                "https://user:pass@example.com/x".into(),
                "plain".into(),
            ],
        )
        .unwrap();
        let shown = plan.display();
        for secret in ["hunter2", "abc123", "xyz", "user:pass"] {
            assert!(!shown.contains(secret), "{shown}");
            assert!(!format!("{plan:?}").contains(secret));
        }
        assert!(shown.contains("<redacted>"), "{shown}");
        assert!(shown.contains("plain"), "{shown}");
        // The plan itself still carries the real argv.
        assert_eq!(plan.args[1], "hunter2");
    }

    #[test]
    fn depth_caps_and_spoofed_error_labels() {
        let many: Vec<String> = (0..MAX_PLAN_ARGS + 1).map(|i| i.to_string()).collect();
        assert!(plan_for(&entry(vec!["tool"]), &many).is_err());
        let big = vec!["x".repeat(MAX_PLAN_ARG_CHARS); 5];
        assert!(plan_for(&entry(vec!["tool"]), &big).is_err(), "total cap");
        let mut e = entry(vec!["https://example.com"]);
        e.name = "Bank\nFAKE\u{202e}login".into();
        let err = plan_for(&e, &[]).unwrap_err();
        assert!(!err.contains('\n') && !err.contains('\u{202e}'), "{err:?}");
    }

    #[test]
    fn depth_execute_revalidates_mutated_plan() {
        // A plan built by hand (or mutated after confirmation)
        // gets the same checks as plan_for: no shell payload,
        // no missing absolute target, no bare-name cwd lookup.
        let shell = LaunchPlan {
            app_id: "desktop:test".into(),
            app_name: "Test".into(),
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "id".into()],
            working_dir: None,
            needs_terminal: false,
        };
        assert!(execute(&shell).is_err());
        let missing = LaunchPlan {
            program: "/nonexistent-dir-xyz/tool".into(),
            args: Vec::new(),
            ..shell.clone()
        };
        let err = execute(&missing).unwrap_err();
        assert!(err.contains("not an executable file"), "{err}");
        let bare = LaunchPlan {
            program: "crabby-no-such-program-xyz".into(),
            args: Vec::new(),
            ..shell
        };
        assert!(execute(&bare).is_err());
    }
}
