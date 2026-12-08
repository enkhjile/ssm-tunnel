#![doc = include_str!("../README.md")]
// The examples are about where code goes in `main`, so they spell `main` out.
#![allow(clippy::needless_doctest_main)]
use std::{
    io::Read,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant},
};
mod attempt;
mod cleanup;
pub mod dependencies;
mod process;
mod sys;
pub use attempt::{Attempt, AttemptGuard, CleanupWatch};
pub use cleanup::{Cleanup, Outcome};
use process::Pipe;
pub use process::dispatch_watchdog;
pub use sys::spawn;

const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const DOCUMENT: &str = "AWS-StartPortForwardingSessionToRemoteHost";
/// The watchdog prints this on stdout once the CLI has exited.
pub(crate) const EXITED: &str = "SSM_TUNNEL_CHILD_EXITED";
/// The most CLI output kept for classifying a short command's result.
pub(crate) const OUTPUT_LIMIT: usize = 16 * 1024;

/// A panic on one reader thread must not make the tunnel unusable, and every
/// value guarded here is consistent between statements, so poisoning is
/// ignored.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// `text` without the line the watchdog appends to the CLI's stdout.
pub(crate) fn without_exit_marker(text: &str) -> &str {
    let text = text.trim();
    text.strip_suffix(EXITED).unwrap_or(text).trim()
}

/// One of the two AWS tools a tunnel runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tool {
    Aws,
    Plugin,
}
impl Tool {
    /// The executable's name, without the platform's suffix.
    fn name(self) -> &'static str {
        match self {
            Self::Aws => "aws",
            Self::Plugin => "session-manager-plugin",
        }
    }
    /// What a user calls it.
    fn label(self) -> &'static str {
        match self {
            Self::Aws => "AWS CLI",
            Self::Plugin => "Session Manager plugin",
        }
    }
    fn file_name(self) -> String {
        format!("{}{}", self.name(), std::env::consts::EXE_SUFFIX)
    }
    fn is_named_by(self, path: &Path) -> bool {
        path.file_name() == Some(std::ffi::OsStr::new(&self.file_name()))
    }
}

/// Why a tunnel could not be opened or used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    message: String,
}
/// The broad reason behind an [`Error`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The target, a path, the profile, region, host or port was refused.
    InvalidConfig,
    /// The AWS CLI or Session Manager plugin could not be found.
    ToolNotFound,
    /// The watchdog or CLI could not be started.
    Spawn,
    /// The attempt was cancelled.
    Cancelled,
    /// The session ended before its listener was ready.
    Ended,
    /// No listener became ready within the startup timeout.
    Timeout,
    /// The tunnel's process has exited.
    Closed,
    /// The attempt already opened a tunnel; each open needs its own attempt.
    AttemptInUse,
}
impl Error {
    fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
    /// What went wrong, for deciding what to do next.
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
    /// A sentence fit to show a user. Never contains raw CLI output.
    pub fn message(&self) -> &str {
        &self.message
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for Error {}

/// Where to forward through, and with which tools. Only `target` is required.
///
/// Build it with [`Config::new`] and set fields after: it is non-exhaustive so
/// that settings can be added without a breaking release.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// A managed instance ID: `i-` or `mi-` and 8 or 17 hex digits.
    pub target: String,
    /// Passed as `--profile`; the CLI's default chain when `None`.
    pub profile: Option<String>,
    /// Passed as `--region`; the CLI's configuration when `None`.
    pub region: Option<String>,
    /// An absolute path to `aws`; `PATH` is searched when `None`.
    pub aws_cli: Option<PathBuf>,
    /// An absolute path to `session-manager-plugin`; `PATH` when `None`.
    pub session_manager_plugin: Option<PathBuf>,
    /// How long the plugin has to report its listener. 30 seconds by default.
    pub startup_timeout: Duration,
}
impl Config {
    /// Settings for `target` (a managed instance ID), with the CLI's default
    /// profile and region, tools found on `PATH`, and the default timeout.
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            profile: None,
            region: None,
            aws_cli: None,
            session_manager_plugin: None,
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
        }
    }
    /// Checks the target ID and tool paths without running anything.
    /// [`Tunnel::open`] does this too; fails with [`ErrorKind::InvalidConfig`].
    pub fn validate(&self) -> Result<(), Error> {
        let invalid = |message: String| Err(Error::new(ErrorKind::InvalidConfig, message));
        let id = self
            .target
            .strip_prefix("i-")
            .or_else(|| self.target.strip_prefix("mi-"));
        if !id.is_some_and(|id| {
            matches!(id.len(), 8 | 17) && id.bytes().all(|b| b.is_ascii_hexdigit())
        }) {
            return invalid("SSM target must be a managed instance ID (i-… or mi-…).".into());
        }
        for (tool, path) in [
            (Tool::Aws, &self.aws_cli),
            (Tool::Plugin, &self.session_manager_plugin),
        ] {
            if path.as_ref().is_some_and(|p| !p.is_absolute()) {
                return invalid(format!("{} path must be absolute.", tool.label()));
            }
        }
        if let Some(path) = &self.session_manager_plugin
            && !Tool::Plugin.is_named_by(path)
        {
            return invalid(format!(
                "Plugin path must name {}.",
                Tool::Plugin.file_name()
            ));
        }
        for value in [&self.profile, &self.region].into_iter().flatten() {
            if value.is_empty() || value.chars().any(char::is_control) {
                return invalid(
                    "AWS profile and region must be nonempty and contain no control characters."
                        .into(),
                );
            }
        }
        Ok(())
    }
}

fn arguments(config: &Config, host: &str, port: u16) -> Result<Vec<String>, Error> {
    config.validate()?;
    if host.is_empty()
        || host.starts_with('/')
        || host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == ',')
        || port == 0
    {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            "SSM forwards to one TCP host and a nonzero port; Unix sockets and host lists are not supported.",
        ));
    }
    let params = serde_json::json!({"host": [host], "portNumber": [port.to_string()], "localPortNumber": ["0"]});
    let mut args = vec![
        "ssm".into(),
        "start-session".into(),
        "--target".into(),
        config.target.clone(),
        "--document-name".into(),
        DOCUMENT.into(),
        "--parameters".into(),
        params.to_string(),
    ];
    args.extend(profile_and_region(config));
    Ok(args)
}

fn profile_and_region(config: &Config) -> impl Iterator<Item = String> + '_ {
    [("--profile", &config.profile), ("--region", &config.region)]
        .into_iter()
        .filter_map(|(flag, value)| Some([flag.to_owned(), value.clone()?]))
        .flatten()
}

/// The AWS tool at `path`, made non-interactive: no pager, no auto-prompt.
fn aws_command(path: &Path) -> Command {
    let mut command = Command::new(path);
    command
        .env("AWS_PAGER", "")
        .env("AWS_CLI_AUTO_PROMPT", "off")
        // The errors are read, as a start's refusal or a cleanup's outcome,
        // and `--output` sets only stdout's format. Older CLIs ignore this.
        .env("AWS_CLI_ERROR_FORMAT", "legacy");
    command
}

fn executable(explicit: Option<&Path>, tool: Tool) -> Result<PathBuf, Error> {
    let found = if let Some(path) = explicit {
        Some(path.to_owned()).filter(|p| p.is_file())
    } else {
        let file = tool.file_name();
        std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(&file))
                .find(|p| p.is_file())
        })
    };
    found.ok_or_else(|| Error::new(ErrorKind::ToolNotFound, format!("Could not find {}. Install it or set its absolute path; a desktop app's PATH can differ from a terminal's.", tool.name())))
}
#[cfg(any(windows, test))]
fn windows_plugin_lookup(aws: &Path, plugin: &Path) -> Result<(), Error> {
    // CreateProcess searches the calling application's directory before cwd
    // and PATH. We set cwd to the selected plugin directory below; refuse a
    // different copy next to aws.exe rather than silently running it.
    let invalid = |message: String| Error::new(ErrorKind::InvalidConfig, message);
    let shadow = aws
        .parent()
        .ok_or_else(|| invalid("AWS CLI path has no parent directory.".into()))?
        // Always the Windows name: this models CreateProcess's search, and its
        // test runs on every platform.
        .join(format!("{}.exe", Tool::Plugin.name()));
    if shadow.exists() {
        let actual = std::fs::canonicalize(shadow).map_err(|e| invalid(e.to_string()))?;
        let selected = std::fs::canonicalize(plugin).map_err(|e| invalid(e.to_string()))?;
        if actual != selected {
            return Err(invalid("Another Session Manager plugin next to the AWS CLI would override the selected plugin. Select that copy or use a different CLI installation.".into()));
        }
    }
    Ok(())
}

fn command(config: &Config, args: &[String]) -> Result<Command, Error> {
    let aws = executable(config.aws_cli.as_deref(), Tool::Aws)?;
    let plugin = executable(config.session_manager_plugin.as_deref(), Tool::Plugin)?;
    let mut paths = vec![
        plugin
            .parent()
            .expect("resolved executable has a parent")
            .to_owned(),
    ];
    if let Some(path) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&path));
    }
    #[cfg(windows)]
    windows_plugin_lookup(&aws, &plugin)?;
    let mut command = aws_command(&aws);
    #[cfg(windows)]
    command.current_dir(plugin.parent().expect("resolved plugin parent"));
    command.args(args).env(
        "PATH",
        std::env::join_paths(paths).map_err(|e| Error::new(ErrorKind::Spawn, e.to_string()))?,
    );
    Ok(command)
}

#[derive(Default)]
struct Output {
    port: Option<u16>,
    session: Option<String>,
    last_diagnostic: Option<String>,
    closed: bool,
    stdout_done: bool,
    /// A StartSession refusal arrives on stderr, which can end after stdout.
    stderr_done: bool,
    /// AWS said no before any session existed.
    start_refused: bool,
}
impl Output {
    fn line(&mut self, line: &str, pipe: Pipe) {
        // Only matched against, never shown: `trim` drops a Windows `\r`.
        let line = line.trim();
        let stdout = pipe == Pipe::Stdout;
        if stdout
            && let Some(session) = line.strip_prefix("Starting session with SessionId: ")
            && valid_session_id(session)
        {
            self.session = Some(session.into());
        }
        // The plugin prints this only after net.Listen succeeds. CLI StartSession
        // banners and stderr must not be mistaken for a listening socket.
        if stdout
            && let Some(rest) = line.strip_prefix("Port ")
            && let Some((port, session)) = rest.split_once(" opened for sessionId ")
            && let Ok(port) = port.parse::<u16>()
            && port != 0
            && let Some(session) = session.strip_suffix('.')
            && valid_session_id(session)
        {
            self.port = Some(port);
            self.session = Some(session.into());
        }
        if stdout && (line.starts_with("Exiting session with sessionId:") || line == EXITED) {
            self.closed = true;
        }
        // CLI tracebacks can contain plugin argv, including session tokens.
        // Keep only classified messages; never surface arbitrary CLI output.
        // Only positive evidence counts: the plugin, which prints the session
        // ID, runs after StartSession succeeded, so a CLI that ends without
        // one for any other reason may have left a session open.
        if pipe == Pipe::Stderr {
            let error = cleanup::without_cli_prefix(line);
            if error.contains("when calling the StartSession operation")
                || cleanup::credentials_missing(error)
            {
                self.start_refused = true;
            }
        }
        if let Some(message) = diagnostic(line) {
            self.last_diagnostic = Some(message.into());
        }
    }
    fn reason(&self) -> String {
        self.last_diagnostic.clone().unwrap_or_else(|| {
            "Check the AWS profile, region, instance connectivity, and installed tools.".into()
        })
    }
}
fn valid_session_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 200
        && id.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b'+' | b'=' | b',')
        })
}
fn diagnostic(line: &str) -> Option<&'static str> {
    let lower = line.to_ascii_lowercase();
    if lower.contains("sso")
        && (lower.contains("expired") || lower.contains("token") || lower.contains("login"))
    {
        Some(
            "AWS SSO login has expired or is unavailable. Run aws sso login (with --profile for this connection), then retry.",
        )
    } else if lower.contains("accessdenied") || lower.contains("not authorized") {
        Some(
            "Access denied. Check permission to start sessions on this instance and the remote-host forwarding document.",
        )
    } else if lower.contains("targetnotconnected") {
        Some(
            "The SSM target is not connected. Check the target, region, agent, and network access.",
        )
    } else if lower.contains("sessionmanagerplugin is not found")
        || lower.contains("session-manager-plugin: not found")
    {
        Some("Session Manager plugin was not found. Install it or set its absolute path.")
    } else if lower.contains("config profile") || lower.contains("could not be found") {
        Some("The AWS profile could not be loaded. Check the profile name.")
    } else if lower.contains("specify a region") {
        Some("Set an AWS region, for this tunnel or in the AWS configuration.")
    } else if lower.contains("expiredtoken")
        || lower.contains("unable to locate credentials")
        || lower.contains("invalidclienttokenid")
    {
        Some("AWS credentials are missing, invalid, or expired. Refresh them and retry.")
    } else if lower.contains("connection to destination port failed") {
        Some(
            "The managed instance could not reach the remote host. Check its DNS and network access to that host and port.",
        )
    } else {
        None
    }
}
// Both long-lived sessions and best-effort cleanup must drain both pipes:
// an unread pipe can block the CLI before it exits.
fn capture_output(process: &mut process::Process) -> Arc<Mutex<Output>> {
    let output = Arc::new(Mutex::new(Output::default()));
    for (pipe, reader) in process.take_pipes() {
        drain(reader, output.clone(), pipe);
    }
    output
}

fn drain(reader: impl Read + Send + 'static, output: Arc<Mutex<Output>>, pipe: Pipe) {
    thread::spawn(move || {
        let emit = |line: &[u8]| lock(&output).line(&String::from_utf8_lossy(line), pipe);
        let mut reader = reader;
        let mut bytes = [0; 1024];
        let mut line = Vec::new();
        let mut oversized = false;
        loop {
            let count = match reader.read(&mut bytes) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            for &byte in &bytes[..count] {
                if byte == b'\n' {
                    if !oversized {
                        emit(&line);
                    }
                    line.clear();
                    oversized = false;
                } else if line.len() < 4096 {
                    line.push(byte);
                } else {
                    oversized = true;
                }
            }
        }
        if !oversized && !line.is_empty() {
            emit(&line);
        }
        let mut output = lock(&output);
        match pipe {
            Pipe::Stdout => output.stdout_done = true,
            Pipe::Stderr => output.stderr_done = true,
        }
    });
}

// Only the background cleanup waits: closing the local tunnel never waits on
// output readers, including a descendant that keeps stdout open indefinitely.
fn cleanup_session(output: &Mutex<Output>, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    loop {
        {
            let output = lock(output);
            let ended = output.stdout_done && output.stderr_done;
            if output.session.is_some() || ended || Instant::now() >= deadline {
                return output.session.clone();
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// An open forward. Dropping it tells every process it started to stop,
/// which releases the local listener, without waiting for them; remote
/// termination runs afterwards in the background and is reported through the
/// [`Attempt`] it was opened with.
pub struct Tunnel {
    local: SocketAddr,
    process: Arc<Mutex<process::Process>>,
    output: Arc<Mutex<Output>>,
    config: Config,
    attempt: Attempt,
}
impl Tunnel {
    /// Starts a forward to `host:port` as the managed instance resolves it,
    /// blocking until the plugin's loopback listener is ready, the session
    /// ends, the startup timeout passes, or `attempt` is cancelled.
    pub fn open(config: &Config, host: &str, port: u16, attempt: &Attempt) -> Result<Self, Error> {
        // A timeout too large to add to now never ends.
        let deadline = Instant::now().checked_add(config.startup_timeout);
        // Claimed first: once this call owns the attempt and starts nothing,
        // no report can come, and a waiting watch is told so.
        attempt.claim()?;
        let process = attempt
            .ensure_not_cancelled()
            .and_then(|()| arguments(config, host, port))
            .and_then(|args| command(config, &args))
            .and_then(|command| attempt.spawn(command))
            .inspect_err(|_| attempt.0.no_report())?;
        let output = capture_output(&mut lock(&process));
        // From here, dropping `tunnel` (on cancellation too) stops it and
        // reports cleanup.
        let mut tunnel = Self {
            local: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            process,
            output,
            config: config.clone(),
            attempt: attempt.clone(),
        };
        loop {
            attempt.ensure_not_cancelled()?;
            let running = lock(&tunnel.process).running();
            let (port, closed, reason) = {
                let out = lock(&tunnel.output);
                (out.port, out.closed, out.reason())
            };
            if !running || closed {
                return Err(Error::new(
                    ErrorKind::Ended,
                    format!("SSM session ended before it was ready. {reason}"),
                ));
            }
            if let Some(port) = port {
                attempt.ensure_not_cancelled()?;
                tunnel.local.set_port(port);
                return Ok(tunnel);
            }
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(Error::new(
                    ErrorKind::Timeout,
                    format!(
                        "SSM tunnel did not become ready within {:?}. {reason}",
                        config.startup_timeout
                    ),
                ));
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
    /// The loopback address to connect to, while the forwarding process lives
    /// and the attempt is not cancelled. Check before every new socket.
    pub fn local_addr(&self) -> Result<SocketAddr, Error> {
        self.attempt.ensure_not_cancelled()?;
        let mut process = lock(&self.process);
        let output = lock(&self.output);
        if live(&mut process, &output) {
            Ok(self.local)
        } else {
            Err(Error::new(
                ErrorKind::Closed,
                format!("SSM tunnel closed. {}", output.reason()),
            ))
        }
    }
    /// The last classified CLI or plugin diagnostic, to explain a failure of
    /// the connection made through the tunnel.
    pub fn diagnostic(&self) -> Option<String> {
        lock(&self.output).last_diagnostic.clone()
    }
}

/// Whether a tunnel is still up: its process runs and the CLI has not said
/// the session closed. Takes guards, since `Drop` reads it under the process
/// lock.
fn live(process: &mut process::Process, output: &Output) -> bool {
    process.running() && !output.closed
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        // Read before stopping it: a CLI that ended without being told to,
        // said AWS refused StartSession or its credentials, and never printed
        // a session ID started no session, so there is nothing to terminate
        // or warn about. One stopped by `cancel` or a timeout might have.
        let ended_unasked = {
            let mut process = lock(&self.process);
            let ended = !process.stopped() && !live(&mut process, &lock(&self.output));
            process.stop();
            ended
        };
        let output = self.output.clone();
        let config = self.config.clone();
        let attempt = self.attempt.clone();
        thread::spawn(
            move || match cleanup_session(&output, Duration::from_secs(1)) {
                Some(session) => {
                    let outcome = cleanup::terminate(&config, &session);
                    attempt.report(Cleanup::new(&config, Some(session), outcome));
                }
                None if ended_unasked && lock(&output).start_refused => attempt.0.no_report(),
                None => attempt.report(Cleanup::new(&config, None, Outcome::MissingId)),
            },
        );
    }
}

/// How long a test fixture that is expected to finish may take. Generous: the
/// suite runs many fixtures at once, each starting a copy of the test binary,
/// and these tests check results, not speed (timeouts have their own tests
/// with short deadlines).
#[cfg(test)]
const SETTLE: Duration = Duration::from_secs(30);

/// Writes an executable script at `path`.
#[cfg(all(test, unix))]
fn write_script(path: &Path, source: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, source).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// Whether process `pid` is gone within `within`.
#[cfg(all(test, unix))]
fn exits_within(pid: i32, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    while unsafe { libc::kill(pid, 0) } == 0 {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(20));
    }
    true
}

#[cfg(test)]
fn config() -> Config {
    Config::new("i-0123456789abcdef0")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::Future,
        pin::Pin,
        task::{Context, Poll, Waker},
    };
    #[test]
    fn cleanup_waits_for_late_stdout_but_not_indefinitely() {
        let output = Arc::new(Mutex::new(Output::default()));
        let pending = output.clone();
        let reader = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            drain(
                std::io::Cursor::new(b"Starting session with SessionId: late-session"),
                pending,
                Pipe::Stdout,
            );
        });
        assert_eq!(
            cleanup_session(&output, Duration::from_secs(2)).as_deref(),
            Some("late-session")
        );
        reader.join().unwrap();

        let unread = Mutex::new(Output::default());
        assert_eq!(cleanup_session(&unread, Duration::from_millis(20)), None);
    }

    #[test]
    fn cleanup_returns_on_eof_before_timeout() {
        let output = Arc::new(Mutex::new(Output::default()));
        drain(std::io::empty(), output.clone(), Pipe::Stdout);
        drain(std::io::empty(), output.clone(), Pipe::Stderr);
        let timeout = Duration::from_secs(2);
        let started = Instant::now();
        assert_eq!(cleanup_session(&output, timeout), None);
        assert!(
            started.elapsed() < timeout,
            "EOF must end the wait, not the deadline"
        );
    }

    #[test]
    fn cleanup_reads_a_refusal_that_ends_after_stdout() {
        let output = Arc::new(Mutex::new(Output::default()));
        drain(std::io::empty(), output.clone(), Pipe::Stdout);
        let late = output.clone();
        let reader = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            drain(
                std::io::Cursor::new(
                    b"An error occurred (TargetNotConnected) when calling the StartSession operation: offline",
                ),
                late,
                Pipe::Stderr,
            );
        });
        assert_eq!(cleanup_session(&output, Duration::from_secs(2)), None);
        assert!(lock(&output).start_refused, "stderr was read to its end");
        reader.join().unwrap();
    }

    #[test]
    fn windows_plugin_override_refuses_a_shadowing_cli_directory() {
        let root =
            std::env::temp_dir().join(format!("ssm-tunnel-plugin-lookup-{}", std::process::id()));
        let cli = root.join("cli");
        let plugins = root.join("plugins");
        std::fs::create_dir_all(&cli).unwrap();
        std::fs::create_dir_all(&plugins).unwrap();
        let chosen = plugins.join("session-manager-plugin.exe");
        let shadow = cli.join("session-manager-plugin.exe");
        std::fs::write(&chosen, b"chosen").unwrap();
        std::fs::write(&shadow, b"different").unwrap();
        assert!(windows_plugin_lookup(&cli.join("aws.exe"), &chosen).is_err());
        assert!(windows_plugin_lookup(&cli.join("aws.exe"), &shadow).is_ok());
        std::fs::remove_file(&shadow).unwrap();
        assert!(windows_plugin_lookup(&cli.join("aws.exe"), &chosen).is_ok());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn parameters_are_json_arguments_not_shell_source() {
        let mut config = config();
        config.profile = Some("a profile;$(echo nope)".into());
        let args = arguments(&config, "db.example.test", 5432).unwrap();
        assert_eq!(args.last().unwrap(), "a profile;$(echo nope)");
        let params: serde_json::Value = serde_json::from_str(&args[7]).unwrap();
        assert_eq!(params["host"][0], "db.example.test");
        assert_eq!(params["localPortNumber"][0], "0");
        assert!(!args.contains(&"--region".to_string()));
    }
    #[test]
    fn refuses_socket_hosts_lists_zero_ports_and_invalid_targets() {
        for host in ["", "/var/run/postgresql", "host1,host2", "host\nname"] {
            assert!(arguments(&config(), host, 5432).is_err());
        }
        assert!(arguments(&config(), "host", 0).is_err());
        // "i-zzzzzzzz" has a valid length, so only the hex check refuses it.
        for target in ["", "-x", "ecs:cluster", "i-zzzzzzzz", "i-0123456789abcdefg"] {
            assert_eq!(
                Config::new(target).validate().unwrap_err().kind(),
                ErrorKind::InvalidConfig
            );
        }
    }
    #[test]
    fn only_a_valid_stdout_bound_port_is_ready() {
        let mut out = Output::default();
        out.line("Starting session with SessionId: user-123", Pipe::Stdout);
        out.line("Port 15432 opened for sessionId user-123.", Pipe::Stderr);
        out.line("Port 0 opened for sessionId user-123.", Pipe::Stdout);
        out.line("Port 65536 opened for sessionId user-123.", Pipe::Stdout);
        assert_eq!(out.port, None);
        out.line("Port 15432 opened for sessionId user-123.", Pipe::Stdout);
        assert_eq!(out.port, Some(15432));
        out.line("Exiting session with sessionId: user-123.", Pipe::Stdout);
        assert!(out.closed);
    }
    #[test]
    fn ssm_readiness_accepts_role_identity_punctuation() {
        for session in [
            "alice+db-0123456789abcdef0",
            "alice=db-0123456789abcdef0",
            "alice,db-0123456789abcdef0",
            "Alice_1+=,.@-0123456789abcdef0",
        ] {
            let mut out = Output::default();
            out.line(
                &format!("Starting session with SessionId: {session}"),
                Pipe::Stdout,
            );
            assert_eq!(out.session.as_deref(), Some(session));
            assert_eq!(out.port, None);
            let mut out = Output::default();
            let ready = format!("Port 15432 opened for sessionId {session}.");
            out.line(&ready, Pipe::Stderr);
            assert_eq!(out.port, None);
            out.line(&ready, Pipe::Stdout);
            assert_eq!(out.port, Some(15432));
            assert_eq!(out.session.as_deref(), Some(session));
        }
    }

    #[test]
    fn ssm_readiness_rejects_malformed_session_ids() {
        for session in ["", "alice db", "alice/db", "alice;db", "alice\"db"] {
            let mut out = Output::default();
            out.line(
                &format!("Starting session with SessionId: {session}"),
                Pipe::Stdout,
            );
            out.line(
                &format!("Port 15432 opened for sessionId {session}."),
                Pipe::Stdout,
            );
            assert_eq!(out.session, None);
            assert_eq!(out.port, None);
        }
        assert!(!valid_session_id(&"a".repeat(201)));
    }

    #[test]
    fn watchdog_exit_invalidates_readiness_before_cleanup_finishes() {
        let mut out = Output::default();
        out.line(
            "Port 15432 opened for sessionId test-session.",
            Pipe::Stdout,
        );
        out.line(EXITED, Pipe::Stdout);
        assert!(out.closed);
    }

    #[test]
    fn only_a_refusal_before_any_session_counts_as_one() {
        for (line, refused) in [
            (
                "An error occurred (AccessDeniedException) when calling the StartSession operation: denied",
                true,
            ),
            (
                "aws: [ERROR]: An error occurred (TargetNotConnected) when calling the StartSession operation: offline",
                true,
            ),
            (
                "Error loading SSO Token: Token for default does not exist",
                true,
            ),
            (
                "[Errno 13] Permission denied: 'session-manager-plugin'",
                false,
            ),
        ] {
            let mut out = Output::default();
            out.line(line, Pipe::Stdout);
            assert!(!out.start_refused, "stdout never counts: {line}");
            out.line(line, Pipe::Stderr);
            assert_eq!(out.start_refused, refused, "{line}");
        }
    }
    #[test]
    fn cli_traceback_cannot_expose_session_tokens() {
        let mut out = Output::default();
        out.line(
            "CalledProcessError: command ['plugin', 'SECRET_TOKEN'] failed",
            Pipe::Stderr,
        );
        assert!(!out.reason().contains("SECRET_TOKEN"));
        out.line("Error loading SSO Token: expired", Pipe::Stderr);
        assert!(out.reason().contains("aws sso login"));
    }
    #[test]
    fn each_startup_failure_gets_its_own_advice() {
        for (line, advice) in [
            (
                "Error loading SSO Token: Token for default does not exist",
                "aws sso login",
            ),
            // An SSO role name is not an SSO login problem.
            (
                "An error occurred (AccessDeniedException) when calling the StartSession operation: User: arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Dev_0123/alice is not authorized to perform: ssm:StartSession",
                "Access denied",
            ),
            (
                "An error occurred (TargetNotConnected) when calling the StartSession operation: i-0123456789abcdef0 is not connected.",
                "target is not connected",
            ),
            (
                "SessionManagerPlugin is not found. Please refer to SessionManager Documentation here: http://docs.aws.amazon.com/console/systems-manager/session-manager-plugin-not-found",
                "plugin was not found",
            ),
            (
                "The config profile (prod) could not be found",
                "profile could not be loaded",
            ),
            (
                "You must specify a region. You can also configure your region by running \"aws configure\".",
                "Set an AWS region",
            ),
            (
                "Unable to locate credentials. You can configure credentials by running \"aws configure\".",
                "credentials are missing",
            ),
            (
                "An error occurred (ExpiredTokenException) when calling the StartSession operation: The security token included in the request is expired",
                "credentials are missing",
            ),
            (
                "Connection to destination port failed, check SSM Agent logs.",
                "could not reach the remote host",
            ),
        ] {
            let message = diagnostic(line);
            assert!(
                message.is_some_and(|message| message.contains(advice)),
                "{line}: {message:?}"
            );
        }
        assert_eq!(diagnostic("Waiting for connections..."), None);
    }
    #[test]
    fn cancelled_attempt_spawns_nothing() {
        let attempt = Attempt::new();
        attempt.cancel();
        let error = Tunnel::open(&config(), "host", 5432, &attempt)
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::Cancelled);
        assert!(error.message().contains("cancelled"));
    }
    #[test]
    fn an_open_that_starts_nothing_resolves_the_watch_with_none() {
        let cancelled = Attempt::new();
        cancelled.cancel();
        for (attempt, config) in [
            (cancelled, config()),
            (Attempt::new(), Config::new("not-an-instance")),
        ] {
            let mut watch = attempt.observe_cleanup();
            assert!(Tunnel::open(&config, "host", 5432, &attempt).is_err());
            let poll = Pin::new(&mut watch).poll(&mut Context::from_waker(Waker::noop()));
            assert!(matches!(poll, Poll::Ready(None)), "the watch still waits");
        }
    }
    #[test]
    fn an_endless_timeout_does_not_overflow() {
        let config = Config {
            startup_timeout: Duration::MAX,
            ..Config::new("not-an-instance")
        };
        let attempt = Attempt::new();
        let error = Tunnel::open(&config, "host", 5432, &attempt).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::InvalidConfig);
        assert_eq!(attempt.observe_cleanup().wait_timeout(Duration::MAX), None);
    }
}

#[cfg(all(test, unix, any(target_os = "macos", target_env = "gnu")))]
fn fake_cli() -> Option<i32> {
    use std::io::Write;
    let role = std::env::var("SSM_TUNNEL_TEST_ROLE").ok()?;
    let record = |text: String| {
        if let Ok(path) = std::env::var("SSM_TUNNEL_TEST_LOG")
            && let Ok(mut file) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
        {
            let _ = writeln!(file, "{} {text}", std::process::id());
        }
    };
    record(format!("role={role}"));
    if role == "cli" {
        return Some(
            Command::new(std::env::current_exe().unwrap())
                .env("SSM_TUNNEL_TEST_ROLE", "plugin")
                .status()
                .unwrap()
                .code()
                .unwrap_or(1),
        );
    }
    let behavior = std::env::var("SSM_TUNNEL_TEST_BEHAVIOR").unwrap();
    if behavior == "fail" {
        let _ = writeln!(
            std::io::stderr(),
            "An error occurred (TargetNotConnected) when calling the StartSession operation: i-0123456789abcdef0 is not connected."
        );
        return Some(1);
    }
    // The plugin failing after StartSession succeeded: no ID, but a session.
    if behavior == "crash" {
        return Some(1);
    }
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    record(format!("bound {port} behavior={behavior}"));
    if behavior != "hang" {
        let _ = writeln!(
            std::io::stdout(),
            "Port {port} opened for sessionId test-session."
        );
        let _ = std::io::stdout().flush();
    }
    if behavior == "exit" {
        // The test connects once it has seen readiness, so this exit can
        // never come before the owner reads the line.
        let _ = listener.accept();
        return Some(1);
    }
    for stream in listener.incoming() {
        let mut stream = stream.unwrap();
        record(format!("accepted {:?}", stream.peer_addr()));
        record(format!("write {:?}", stream.write_all(b"ssm-test")));
    }
    Some(0)
}

#[cfg(all(test, unix, any(target_os = "macos", target_env = "gnu")))]
mod lifecycle_tests {
    use super::*;
    use std::{fs, net::TcpStream, sync::atomic::Ordering};
    /// Waits until nothing accepts on `address`, failing with `what` at
    /// `deadline`.
    fn wait_closed(address: SocketAddr, deadline: Instant, what: &str) {
        while TcpStream::connect(address).is_ok() {
            assert!(Instant::now() < deadline, "{what}");
            thread::sleep(Duration::from_millis(20));
        }
    }
    struct Fixture {
        root: PathBuf,
        config: Config,
        attempt: Attempt,
    }
    impl Fixture {
        fn open_on_thread(&self, attempt: &Attempt) -> thread::JoinHandle<Result<Tunnel, Error>> {
            let (config, attempt) = (self.config.clone(), attempt.clone());
            thread::spawn(move || Tunnel::open(&config, "db.example", 5432, &attempt))
        }
        fn wait_until_bound(&self) {
            let log = self.root.join("test.log");
            let deadline = Instant::now() + SETTLE;
            while !fs::read_to_string(&log).is_ok_and(|log| log.contains(" bound ")) {
                assert!(Instant::now() < deadline, "the fake plugin never started");
                thread::sleep(Duration::from_millis(20));
            }
        }
        fn open(&self) -> Tunnel {
            Tunnel::open(&self.config, "db.example", 5432, &self.attempt).unwrap_or_else(|error| {
                panic!(
                    "{error}; fake log: {:?}",
                    fs::read_to_string(self.root.join("test.log"))
                )
            })
        }
        fn new(behavior: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "ssm tunnel {} {} {}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&root).unwrap();
            let aws = root.join("aws");
            let executable = std::env::current_exe().unwrap();
            let quoted = executable.to_str().unwrap().replace('\'', "'\\''");
            let log = root.join("test.log").display().to_string();
            write_script(
                &aws,
                &format!(
                    "#!/bin/sh\nif [ \"$2\" = terminate-session ]; then exit 0; fi\nexport SSM_TUNNEL_TEST_ROLE=cli SSM_TUNNEL_TEST_BEHAVIOR={behavior}\nexport SSM_TUNNEL_TEST_LOG='{log}'\nexec '{quoted}'\n"
                ),
            );
            let plugin = root.join(Tool::Plugin.name());
            write_script(&plugin, "#!/bin/sh\nexit 0\n");
            Self {
                root,
                config: Config {
                    aws_cli: Some(aws),
                    session_manager_plugin: Some(plugin),
                    ..Config::new("i-0123456789abcdef0")
                },
                attempt: Attempt::new(),
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    fn cleanup_result(watch: CleanupWatch) -> Cleanup {
        watch
            .wait_timeout(Duration::from_secs(5))
            .expect("cleanup result was never delivered")
    }
    #[test]
    fn ready_tunnel_dials_and_drop_releases_port() {
        let fixture = Fixture::new("ready");
        let tunnel = fixture.open();
        let address = tunnel.local_addr().unwrap();
        assert!(address.ip().is_loopback());
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut response = [0; 8];
        if let Err(error) = stream.read_exact(&mut response) {
            thread::sleep(Duration::from_millis(50));
            panic!(
                "read failed {error}; address={address}; diag={:?}",
                fs::read_to_string(fixture.root.join("test.log"))
            );
        }
        assert_eq!(&response, b"ssm-test");
        drop(stream);
        drop(tunnel);
        wait_closed(
            address,
            Instant::now() + Duration::from_secs(3),
            "listener survived drop",
        );
    }
    #[test]
    fn cleanup_recovers_session_id_parsed_after_drop() {
        let fixture = Fixture::new("ready");
        let mut tunnel = fixture.open();
        // Hold the reader's result until after Drop, as when stdout is buffered
        // but its drain thread has not yet been scheduled.
        let output = Arc::new(Mutex::new(Output::default()));
        tunnel.output = output.clone();
        fs::write(
            fixture.config.aws_cli.as_ref().unwrap(),
            "#!/bin/sh\nprintf '{\"SessionId\":\"late-session\"}'\n",
        )
        .unwrap();
        let receiver = fixture.attempt.observe_cleanup();
        drop(tunnel);
        // Reaching here before providing output proves local Drop did not wait.
        output.lock().unwrap().line(
            "Starting session with SessionId: late-session",
            Pipe::Stdout,
        );
        let result = cleanup_result(receiver);
        assert_eq!(result.outcome, Outcome::Confirmed);
        assert_eq!(result.session.as_deref(), Some("late-session"));
    }

    #[test]
    fn cleanup_result_waits_for_last_tunnel_owner() {
        let fixture = Fixture::new("ready");
        let tunnel = Arc::new(fixture.open());
        let last = tunnel.clone();
        let receiver = fixture.attempt.observe_cleanup();
        drop(tunnel);
        assert_eq!(receiver.try_take(), None);
        drop(last);
        let result = cleanup_result(receiver);
        assert_eq!(
            result.outcome,
            Outcome::Unconfirmed,
            "fake CLI returns no JSON"
        );
        assert!(result.session.is_some());
    }

    #[test]
    fn cleanup_success_reports_the_original_session_and_configuration() {
        let mut fixture = Fixture::new("ready");
        fixture.config.profile = Some("test-profile".into());
        fixture.config.region = Some("test-region".into());
        let tunnel = fixture.open();
        fs::write(
            fixture.config.aws_cli.as_ref().unwrap(),
            "#!/bin/sh\nprintf '{\"SessionId\":\"test-session\"}'\n",
        )
        .unwrap();
        let receiver = fixture.attempt.observe_cleanup();
        drop(tunnel);
        assert_eq!(
            cleanup_result(receiver),
            Cleanup::new(
                &fixture.config,
                Some("test-session".into()),
                Outcome::Confirmed
            )
        );
    }

    #[test]
    fn cleanup_timeout_does_not_hold_the_local_listener_open() {
        let fixture = Fixture::new("ready");
        let tunnel = fixture.open();
        let address = tunnel.local_addr().unwrap();
        fs::write(
            fixture.config.aws_cli.as_ref().unwrap(),
            "#!/bin/sh\nsleep 60\n",
        )
        .unwrap();
        let receiver = fixture.attempt.observe_cleanup();
        let started = Instant::now();
        drop(tunnel);
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "drop waited for AWS"
        );
        wait_closed(
            address,
            started + Duration::from_secs(2),
            "listener waited for AWS timeout",
        );
        assert_eq!(
            receiver.try_take(),
            None,
            "remote termination should still be waiting after the local listener closes"
        );
        let result = cleanup_result(receiver);
        assert_eq!(result.outcome, Outcome::Transient);
        assert!(result.can_retry());
    }

    #[test]
    fn cleanup_without_a_session_id_reports_uncertainty() {
        let mut fixture = Fixture::new("hang");
        fixture.config.startup_timeout = Duration::from_millis(100);
        let receiver = fixture.attempt.observe_cleanup();
        let error = Tunnel::open(&fixture.config, "db.example", 5432, &fixture.attempt)
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::Timeout);
        let result = cleanup_result(receiver);
        assert_eq!(result.outcome, Outcome::MissingId);
        assert!(result.session.is_none());
        assert!(!result.can_retry());
    }

    #[test]
    fn a_refused_start_reports_no_cleanup_but_a_cancelled_one_does() {
        // The fake CLI exits 1 without printing a session ID, saying
        // StartSession was refused.
        let fixture = Fixture::new("fail");
        let watch = fixture.attempt.observe_cleanup();
        let error = Tunnel::open(&fixture.config, "db.example", 5432, &fixture.attempt)
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::Ended);
        let started = Instant::now();
        assert_eq!(watch.wait_timeout(SETTLE).map(|c| c.outcome), None);
        assert!(started.elapsed() < SETTLE, "the watch was never resolved");

        // Without that, the session may exist.
        let fixture = Fixture::new("crash");
        let watch = fixture.attempt.observe_cleanup();
        assert!(Tunnel::open(&fixture.config, "db.example", 5432, &fixture.attempt).is_err());
        assert_eq!(cleanup_result(watch).outcome, Outcome::MissingId);

        let fixture = Fixture::new("hang");
        let watch = fixture.attempt.observe_cleanup();
        let worker = fixture.open_on_thread(&fixture.attempt);
        // Once the fake plugin has bound, the tunnel is registered: only
        // then does this cancel stop a started process.
        fixture.wait_until_bound();
        fixture.attempt.cancel();
        assert!(worker.join().unwrap().is_err());
        assert_eq!(cleanup_result(watch).outcome, Outcome::MissingId);
    }

    #[test]
    fn a_refusal_skips_the_report_only_when_the_cli_ended_on_its_own() {
        // Both CLIs said AWS refused, and both have exited by the drop; only
        // the one the app stopped still reports.
        for (script, stopped_by_app, outcome) in [
            ("exit 1", false, None),
            ("exec sleep 60", true, Some(Outcome::MissingId)),
        ] {
            let attempt = Attempt::new();
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            let process = attempt.spawn(command).unwrap();
            if stopped_by_app {
                lock(&process).stop();
            }
            let deadline = Instant::now() + SETTLE;
            while lock(&process).running() {
                assert!(Instant::now() < deadline, "{script}: never exited");
                thread::sleep(Duration::from_millis(20));
            }
            let output = Output {
                start_refused: true,
                stdout_done: true,
                stderr_done: true,
                ..Output::default()
            };
            let watch = attempt.observe_cleanup();
            drop(Tunnel {
                local: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                process,
                output: Arc::new(Mutex::new(output)),
                config: config(),
                attempt,
            });
            assert_eq!(
                watch.wait_timeout(SETTLE).map(|cleanup| cleanup.outcome),
                outcome,
                "{script}"
            );
        }
    }
    #[test]
    fn cancel_during_a_spawn_stops_the_process_before_returning() {
        let attempt = Attempt::new();
        // Holding every spawn makes the attempt's own spawn wait inside it.
        let spawns = sys::hold_spawns();
        let spawning = {
            let attempt = attempt.clone();
            thread::spawn(move || {
                let mut command = Command::new("/bin/sh");
                command.args(["-c", "exec sleep 60"]);
                attempt.spawn(command)
            })
        };
        let deadline = Instant::now() + SETTLE;
        while attempt.0.tunnel.try_lock().is_ok() {
            assert!(Instant::now() < deadline, "the spawn never started");
            thread::sleep(Duration::from_millis(5));
        }
        let cancelling = {
            let attempt = attempt.clone();
            thread::spawn(move || attempt.cancel())
        };
        drop(spawns);
        cancelling.join().unwrap();
        let process = spawning.join().unwrap().unwrap();
        assert!(
            lock(&process).stopped(),
            "cancel returned before stopping it"
        );
    }
    #[test]
    fn plugin_exit_is_not_a_live_tunnel() {
        let fixture = Fixture::new("exit");
        let tunnel = fixture.open();
        // The fake plugin exits once it has accepted a connection.
        drop(TcpStream::connect(tunnel.local_addr().unwrap()).unwrap());
        let deadline = Instant::now() + Duration::from_secs(3);
        while tunnel.local_addr().is_ok() {
            assert!(Instant::now() < deadline, "dead plugin reported live");
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(tunnel.local_addr().unwrap_err().kind(), ErrorKind::Closed);
    }
    #[test]
    fn timeout_and_cancellation_end_startup() {
        let mut fixture = Fixture::new("hang");
        fixture.config.startup_timeout = Duration::from_millis(100);
        let error = Tunnel::open(&fixture.config, "db.example", 5432, &fixture.attempt)
            .err()
            .unwrap();
        assert!(
            error
                .message()
                .contains("did not become ready within 100ms"),
            "{error}"
        );
        fixture.config.startup_timeout = DEFAULT_STARTUP_TIMEOUT;
        let attempt = Attempt::new();
        let worker = fixture.open_on_thread(&attempt);
        // Cancel mid-startup: once the fake plugin has bound, never before.
        fixture.wait_until_bound();
        attempt.cancel();
        let error = worker.join().unwrap().err().unwrap();
        assert_eq!(error.kind(), ErrorKind::Cancelled);
    }
    #[test]
    fn cancellation_after_readiness_closes_the_tunnel() {
        let fixture = Fixture::new("ready");
        let tunnel = fixture.open();
        let address = tunnel.local_addr().unwrap();
        fixture.attempt.cancel();
        assert_eq!(
            tunnel.local_addr().unwrap_err().kind(),
            ErrorKind::Cancelled
        );
        wait_closed(
            address,
            Instant::now() + Duration::from_secs(3),
            "listener survived cancellation",
        );
    }
    #[test]
    fn cancel_has_stopped_the_watchdog_when_it_returns() {
        let fixture = Fixture::new("ready");
        let tunnel = fixture.open();
        fixture.attempt.cancel();
        let process = lock(&tunnel.process);
        assert!(
            process.child.as_ref().unwrap().stdin.is_none(),
            "cancel returned with the watchdog's stdin still open"
        );
    }
    #[test]
    fn an_attempt_opens_one_tunnel_so_its_report_cannot_be_replaced() {
        let fixture = Fixture::new("ready");
        let tunnel = fixture.open();
        let error = Tunnel::open(&fixture.config, "db.example", 5432, &fixture.attempt)
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::AttemptInUse);
        assert!(tunnel.local_addr().is_ok(), "the first tunnel is untouched");
        drop(tunnel);
        // Let the report land unobserved: wait for it without taking it.
        let slot = &fixture.attempt.0.cleanup;
        let (state, waited) = slot
            .ready
            .wait_timeout_while(lock(&slot.state), SETTLE, |state| state.result.is_none())
            .unwrap();
        assert!(!waited.timed_out(), "the report never landed");
        drop(state);
        let watch = fixture.attempt.observe_cleanup();
        let report = watch.wait_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(report.session.as_deref(), Some("test-session"));
    }
    #[test]
    fn finishing_attempt_keeps_established_tunnel_alive() {
        let fixture = Fixture::new("ready");
        let guard = fixture.attempt.guard();
        let tunnel = fixture.open();
        fixture.attempt.finish().unwrap();
        drop(guard);
        assert!(!fixture.attempt.is_cancelled());
        assert!(tunnel.local_addr().is_ok());
    }
    #[test]
    fn cancelling_one_attempt_leaves_another_tunnel_with_the_same_settings_open() {
        let connect = Fixture::new("ready");
        let established = connect.open();
        connect.attempt.finish().unwrap();
        let test = Attempt::new();
        let guard = test.guard();
        let probe = Tunnel::open(&connect.config, "db.example", 5432, &test).unwrap();
        let probed = probe.local_addr().unwrap();
        drop(guard);
        wait_closed(
            probed,
            Instant::now() + Duration::from_secs(3),
            "cancelled test survived",
        );
        let address = established.local_addr().unwrap();
        let mut stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut response = [0; 8];
        stream.read_exact(&mut response).unwrap();
        assert_eq!(&response, b"ssm-test");
    }
}
