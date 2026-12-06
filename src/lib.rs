#![doc = include_str!("../README.md")]
// The examples are about where code goes in `main`, so they spell `main` out.
#![allow(clippy::needless_doctest_main)]
use std::{
    future::Future,
    io::Read,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    process::{Child, Command},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll, Waker},
    thread,
    time::{Duration, Instant},
};
mod cleanup;
pub mod dependencies;
mod process;
mod sys;
pub use cleanup::Outcome;
pub use process::dispatch_watchdog;
pub use sys::spawn;

const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
const DOCUMENT: &str = "AWS-StartPortForwardingSessionToRemoteHost";
/// The watchdog prints this on stdout once the CLI has exited.
pub(crate) const EXITED: &str = "SSM_TUNNEL_CHILD_EXITED";
/// The most CLI output kept for classifying a short command's result.
pub(crate) const OUTPUT_LIMIT: usize = 16 * 1024;
const PLUGIN: &str = "session-manager-plugin";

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

/// `name` as an executable's file name on this platform.
fn file_name(name: &str) -> String {
    format!("{name}{}", std::env::consts::EXE_SUFFIX)
}
/// Whether `path` names the Session Manager plugin's executable.
fn names_plugin(path: &Path) -> bool {
    path.file_name() == Some(std::ffi::OsStr::new(&file_name(PLUGIN)))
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

/// One try at connecting: it can be cancelled until it is finished, and it
/// receives the remote termination report of the tunnel it opened. It opens
/// at most one tunnel, so that report is never replaced by another's.
///
/// Clones share state. An attempt is runtime-only and never serialized.
#[derive(Clone, Debug, Default)]
pub struct Attempt(Arc<AttemptState>);
#[derive(Debug, Default)]
struct AttemptState {
    state: AtomicU8,
    cleanup: Arc<Slot>,
    /// The process of the tunnel being opened, for `cancel` to stop. Weak, so
    /// an attempt never keeps a dropped tunnel's process alive.
    tunnel: Mutex<Option<Weak<Mutex<process::Process>>>>,
    used: std::sync::atomic::AtomicBool,
}
impl AttemptState {
    /// No tunnel can report any more: an observer still waiting gets `None`.
    fn no_report(&self) {
        self.cleanup.update(|slot| slot.closed = true);
    }
}
impl Drop for AttemptState {
    fn drop(&mut self) {
        self.no_report();
    }
}
impl PartialEq for Attempt {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for Attempt {}
impl Attempt {
    // Cancellation and completion can only win while the attempt is opening.
    const OPENING: u8 = 0;
    const CANCELLED: u8 = 1;
    const FINISHED: u8 = 2;

    /// A fresh attempt: not cancelled, not finished, with no tunnel yet.
    pub fn new() -> Self {
        Self::default()
    }
    /// Stops startup, or closes a tunnel that is ready but not yet finished:
    /// its processes are told to stop before this returns. Does nothing once
    /// [`Attempt::finish`] has succeeded.
    pub fn cancel(&self) {
        let registered = {
            // The same lock `register` checks under, so a tunnel is either
            // stopped here or refused there.
            let mut tunnel = lock(&self.0.tunnel);
            if self
                .0
                .state
                .compare_exchange(
                    Self::OPENING,
                    Self::CANCELLED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
            {
                return;
            }
            tunnel.take()
        };
        if let Some(process) = registered.and_then(|weak| weak.upgrade()) {
            lock(&process).stop();
        }
    }
    fn claim(&self) -> Result<(), Error> {
        if self.0.used.swap(true, Ordering::AcqRel) {
            Err(Error::new(
                ErrorKind::AttemptInUse,
                "This connection attempt already opened an SSM tunnel; start a new attempt.",
            ))
        } else {
            Ok(())
        }
    }
    fn register(&self, process: &Arc<Mutex<process::Process>>) -> Result<(), Error> {
        let mut tunnel = lock(&self.0.tunnel);
        self.check()?;
        *tunnel = Some(Arc::downgrade(process));
        Ok(())
    }
    /// Whether [`Attempt::cancel`] won before the attempt finished.
    pub fn is_cancelled(&self) -> bool {
        self.0.state.load(Ordering::Acquire) == Self::CANCELLED
    }
    /// Marks the attempt complete, so a later [`Attempt::cancel`] or a
    /// dropped [`AttemptGuard`] leaves its tunnel open. Fails if it was
    /// cancelled first.
    pub fn finish(&self) -> Result<(), Error> {
        self.0
            .state
            .compare_exchange(
                Self::OPENING,
                Self::FINISHED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map(|_| {
                lock(&self.0.tunnel).take();
            })
            .map_err(|_| Error::new(ErrorKind::Cancelled, "Connection cancelled."))
    }
    fn check(&self) -> Result<(), Error> {
        if self.is_cancelled() {
            Err(Error::new(
                ErrorKind::Cancelled,
                "SSM connection cancelled.",
            ))
        } else {
            Ok(())
        }
    }
    /// A guard that cancels the attempt when dropped.
    pub fn guard(&self) -> AttemptGuard {
        AttemptGuard(self.clone())
    }
    /// The remote termination report of this attempt's tunnel, delivered
    /// once, to whichever watch takes it first, whether the tunnel was
    /// dropped after use, after a failed or cancelled startup, or before its
    /// session ID arrived. Resolves to `None` once no report can come:
    /// [`Tunnel::open`] failed before starting anything, the CLI ended on its
    /// own without a session ID (AWS refused to start one), or every clone
    /// of this attempt was dropped with no report waiting.
    pub fn observe_cleanup(&self) -> CleanupWatch {
        CleanupWatch(self.0.cleanup.clone())
    }
    fn report(&self, result: Cleanup) {
        // Kept until observed, even when cleanup beats the observer.
        self.0.cleanup.update(|slot| slot.result = Some(result));
    }
    /// Hands the attempt a report as a tunnel would, for consumers' tests.
    /// Needs the `test-support` feature.
    #[cfg(feature = "test-support")]
    pub fn report_cleanup(&self, result: Cleanup) {
        self.report(result);
    }
}
/// Cancels its [`Attempt`] when dropped, unless it was finished first.
pub struct AttemptGuard(Attempt);
impl Drop for AttemptGuard {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

#[derive(Debug, Default)]
struct Slot {
    state: Mutex<SlotState>,
    ready: Condvar,
}
#[derive(Debug, Default)]
struct SlotState {
    result: Option<Cleanup>,
    closed: bool,
    // Every pending watch of the attempt; the first to look takes the report.
    wakers: Vec<Waker>,
}
impl Slot {
    fn update(&self, change: impl FnOnce(&mut SlotState)) {
        let mut state = lock(&self.state);
        change(&mut state);
        let wakers = std::mem::take(&mut state.wakers);
        drop(state);
        self.ready.notify_all();
        for waker in wakers {
            waker.wake();
        }
    }
}

/// Waits for an [`Attempt`]'s remote termination report: block on it, poll
/// it, or `.await` it on any executor (it needs no runtime or reactor).
#[derive(Debug)]
pub struct CleanupWatch(Arc<Slot>);
impl CleanupWatch {
    /// The report, if it has arrived.
    pub fn try_take(&self) -> Option<Cleanup> {
        lock(&self.0.state).result.take()
    }
    /// The report, or `None` once none can come (see
    /// [`Attempt::observe_cleanup`]).
    pub fn wait(&self) -> Option<Cleanup> {
        self.wait_until(None)
    }
    /// As [`CleanupWatch::wait`], giving up after `timeout`.
    pub fn wait_timeout(&self, timeout: Duration) -> Option<Cleanup> {
        // A timeout too large to add to now never ends, as with `wait`.
        self.wait_until(Instant::now().checked_add(timeout))
    }
    fn wait_until(&self, deadline: Option<Instant>) -> Option<Cleanup> {
        let mut state = lock(&self.0.state);
        loop {
            if let Some(result) = state.result.take() {
                return Some(result);
            }
            if state.closed {
                return None;
            }
            state = match deadline {
                None => self
                    .0
                    .ready
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(deadline) => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return None;
                    }
                    self.0
                        .ready
                        .wait_timeout(state, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            };
        }
    }
}
impl Future for CleanupWatch {
    type Output = Option<Cleanup>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut state = lock(&self.0.state);
        if let Some(result) = state.result.take() {
            Poll::Ready(Some(result))
        } else if state.closed {
            Poll::Ready(None)
        } else {
            if !state.wakers.iter().any(|w| w.will_wake(cx.waker())) {
                state.wakers.push(cx.waker().clone());
            }
            Poll::Pending
        }
    }
}

/// A remote termination result, with what is needed to try again.
///
/// Profile and region are the configured settings, not a verified identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cleanup {
    /// How remote termination went.
    pub outcome: Outcome,
    /// The SSM session ID, if the CLI reported one.
    pub session: Option<String>,
    /// The configured AWS profile.
    pub profile: Option<String>,
    /// The configured AWS region.
    pub region: Option<String>,
    config: Config,
}
impl Cleanup {
    /// A result for `session`, opened with `config`, that ended in `outcome`.
    pub fn new(config: &Config, session: Option<String>, outcome: Outcome) -> Self {
        Self {
            outcome,
            session,
            profile: config.profile.clone(),
            region: config.region.clone(),
            config: config.clone(),
        }
    }
    /// Whether [`Cleanup::retry`] can do anything: a session ID is known and
    /// termination is not yet confirmed.
    pub fn can_retry(&self) -> bool {
        self.session.is_some() && !matches!(self.outcome, Outcome::Confirmed | Outcome::MissingId)
    }
    /// Runs `terminate-session` again with the original CLI, profile and
    /// region, through the CLI's normal credential chain. Blocks for at most
    /// about four seconds. Does not update `self`.
    ///
    /// In a process that never ran [`dispatch_watchdog`] nothing can be
    /// started, so this returns [`Outcome::Unconfirmed`].
    pub fn retry(&self) -> Outcome {
        match &self.session {
            Some(session) => terminate(&self.config, session),
            None => Outcome::MissingId,
        }
    }
}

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
        for (label, path) in [
            ("AWS CLI", &self.aws_cli),
            ("Session Manager plugin", &self.session_manager_plugin),
        ] {
            if path.as_ref().is_some_and(|p| !p.is_absolute()) {
                return invalid(format!("{label} path must be absolute."));
            }
        }
        if let Some(path) = &self.session_manager_plugin
            && !names_plugin(path)
        {
            return invalid(format!("Plugin path must name {}.", file_name(PLUGIN)));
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

/// `--profile` and `--region`, for those that are set.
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
        .env("AWS_CLI_AUTO_PROMPT", "off");
    command
}

fn executable(explicit: Option<&Path>, name: &str) -> Result<PathBuf, Error> {
    let found = if let Some(path) = explicit {
        Some(path.to_owned()).filter(|p| p.is_file())
    } else {
        let file = file_name(name);
        std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(&file))
                .find(|p| p.is_file())
        })
    };
    found.ok_or_else(|| Error::new(ErrorKind::ToolNotFound, format!("Could not find {name}. Install it or set its absolute path; a desktop app's PATH can differ from a terminal's.")))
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
        .join("session-manager-plugin.exe");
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
    let aws = executable(config.aws_cli.as_deref(), "aws")?;
    let plugin = executable(config.session_manager_plugin.as_deref(), PLUGIN)?;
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

// Keep the established command environment when possible, but cleanup does
// not require the Session Manager plugin itself.
fn cleanup_command(config: &Config, args: &[String]) -> Result<Command, Error> {
    let mut command = match command(config, args) {
        Ok(command) => command,
        Err(_) => {
            let mut command = aws_command(&executable(config.aws_cli.as_deref(), "aws")?);
            command.args(args);
            command
        }
    };
    // --output controls stdout, not errors. Older CLIs ignore this environment setting.
    command.env("AWS_CLI_ERROR_FORMAT", "legacy");
    Ok(command)
}

#[derive(Default)]
struct Output {
    port: Option<u16>,
    session: Option<String>,
    last_diagnostic: Option<String>,
    closed: bool,
    stdout_done: bool,
}
impl Output {
    fn line(&mut self, line: &str, stdout: bool) {
        let line = sys::printable(line);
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
        if let Some(message) = diagnostic(&line) {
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
fn capture_output(child: &mut Child) -> Arc<Mutex<Output>> {
    let output = Arc::new(Mutex::new(Output::default()));
    drain(
        child.stdout.take().expect("stdout piped"),
        output.clone(),
        true,
    );
    drain(
        child.stderr.take().expect("stderr piped"),
        output.clone(),
        false,
    );
    output
}

fn drain(reader: impl Read + Send + 'static, output: Arc<Mutex<Output>>, stdout: bool) {
    thread::spawn(move || {
        let emit = |line: &[u8]| lock(&output).line(&String::from_utf8_lossy(line), stdout);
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
        if stdout {
            lock(&output).stdout_done = true;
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
            if output.session.is_some() || output.stdout_done || Instant::now() >= deadline {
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
        let mut process = attempt
            .check()
            .and_then(|()| arguments(config, host, port))
            .and_then(|args| command(config, &args))
            .and_then(|command| {
                process::Process::spawn(command).map_err(|e| {
                    Error::new(ErrorKind::Spawn, format!("Could not start SSM tunnel: {e}"))
                })
            })
            .inspect_err(|_| attempt.0.no_report())?;
        let output = capture_output(process.child.as_mut().unwrap());
        let mut tunnel = Self {
            local: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            process: Arc::new(Mutex::new(process)),
            output,
            config: config.clone(),
            attempt: attempt.clone(),
        };
        // Cancelled already: dropping `tunnel` stops it and reports cleanup.
        attempt.register(&tunnel.process)?;
        loop {
            attempt.check()?;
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
                attempt.check()?;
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
        self.attempt.check()?;
        let running = lock(&self.process).running();
        let output = lock(&self.output);
        if running && !output.closed {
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

fn cleanup_response(bytes: &[u8], session: &str) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(without_exit_marker(text)) else {
        return false;
    };
    value.get("SessionId").and_then(|id| id.as_str()) == Some(session)
}

// The CLI budget excludes the watchdog's bounded descendant shutdown and pipe drain.
fn cleanup_deadline(command_deadline: Instant, exited: Option<Instant>) -> (Instant, Outcome) {
    match exited.filter(|at| *at <= command_deadline) {
        Some(at) => (at + Duration::from_secs(1), Outcome::Unconfirmed),
        None => (command_deadline, Outcome::Transient),
    }
}

// A timely exit marker can arrive while a pipe reader is still finishing.
fn receive_cleanup_pipe<T>(
    deadline: impl Fn() -> Instant,
    mut receive: impl FnMut(Duration) -> Result<T, std::sync::mpsc::RecvTimeoutError>,
) -> Option<T> {
    loop {
        let until = deadline();
        match receive(until.saturating_duration_since(Instant::now())) {
            Ok(value) => return Some(value),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) if deadline() > until => continue,
            Err(_) => return None,
        }
    }
}

fn run_cleanup(command: Command, session: &str, timeout: Duration) -> Outcome {
    let command_deadline = Instant::now() + timeout;
    let exited = Arc::new(Mutex::new(None));
    let Ok(mut process) = process::Process::spawn(command) else {
        return Outcome::Unconfirmed;
    };
    let child = process.child.as_mut().expect("cleanup child");
    let (send, receive) = std::sync::mpsc::channel();
    for (stdout, mut pipe) in [
        (
            true,
            Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>,
        ),
        (
            false,
            Box::new(child.stderr.take().unwrap()) as Box<dyn Read + Send>,
        ),
    ] {
        let send = send.clone();
        let exited = exited.clone();
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let mut buffer = [0u8; 1024];
            let result = loop {
                match pipe.read(&mut buffer) {
                    Ok(0) => break Ok(bytes),
                    Ok(count) => {
                        let keep = count.min((OUTPUT_LIMIT + 1).saturating_sub(bytes.len()));
                        bytes.extend_from_slice(&buffer[..keep]);
                        if stdout {
                            let mut exited = lock(&exited);
                            let marker = EXITED.as_bytes();
                            if exited.is_none()
                                && bytes.windows(marker.len()).any(|part| part == marker)
                            {
                                *exited = Some(Instant::now());
                            }
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(error) => break Err(error),
                }
            };
            let _ = send.send((stdout, result));
        });
    }
    drop(send);
    let success = loop {
        let (deadline, timeout_outcome) = cleanup_deadline(command_deadline, *lock(&exited));
        if Instant::now() >= deadline {
            process.stop();
            return timeout_outcome;
        }
        match process.child.as_mut().unwrap().try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(_) => return Outcome::Unconfirmed,
        }
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    for _ in 0..2 {
        match receive_cleanup_pipe(
            || cleanup_deadline(command_deadline, *lock(&exited)).0,
            |timeout| receive.recv_timeout(timeout),
        ) {
            Some((is_stdout, Ok(bytes))) => {
                if is_stdout {
                    stdout = bytes;
                } else {
                    stderr = bytes;
                }
            }
            _ => return Outcome::Unconfirmed,
        }
    }
    cleanup::classify(success, &stdout, &stderr, session)
}

fn terminate(config: &Config, session: &str) -> Outcome {
    let mut args = vec![
        "ssm".into(),
        "terminate-session".into(),
        "--session-id".into(),
        session.into(),
        "--output".into(),
        "json".into(),
    ];
    args.extend(profile_and_region(config));
    cleanup_command(config, &args).map_or(Outcome::Unconfirmed, |command| {
        run_cleanup(command, session, Duration::from_secs(3))
    })
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        // Read before stopping it: a CLI that ended without being told to,
        // say because AWS refused StartSession, and never printed a session
        // ID started no session, so there is nothing to terminate or warn
        // about. One stopped by `cancel` or a timeout might have.
        let ended_unasked = {
            let mut process = lock(&self.process);
            let ended = !process.stopped && (lock(&self.output).closed || !process.running());
            process.stop();
            ended
        };
        let output = self.output.clone();
        let config = self.config.clone();
        let attempt = self.attempt.clone();
        thread::spawn(
            move || match cleanup_session(&output, Duration::from_secs(1)) {
                Some(session) => {
                    let outcome = terminate(&config, &session);
                    attempt.report(Cleanup::new(&config, Some(session), outcome));
                }
                None if ended_unasked => attempt.0.no_report(),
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
mod tests {
    use super::*;
    fn config() -> Config {
        Config::new("i-0123456789abcdef0")
    }
    #[test]
    fn cleanup_waits_for_late_stdout_but_not_indefinitely() {
        let output = Arc::new(Mutex::new(Output::default()));
        let pending = output.clone();
        let reader = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            drain(
                std::io::Cursor::new(b"Starting session with SessionId: late-session"),
                pending,
                true,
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
    fn cleanup_returns_on_stdout_eof_before_timeout() {
        let output = Arc::new(Mutex::new(Output::default()));
        drain(std::io::empty(), output.clone(), true);
        let timeout = Duration::from_secs(2);
        let started = Instant::now();
        assert_eq!(cleanup_session(&output, timeout), None);
        assert!(
            started.elapsed() < timeout,
            "EOF must end the wait, not the deadline"
        );
    }

    #[test]
    fn cleanup_completed_before_subscription_is_delivered() {
        for outcome in [Outcome::Unconfirmed, Outcome::Confirmed] {
            let attempt = Attempt::new();
            let mut config = config();
            config.profile = Some("test-profile".into());
            config.region = Some("test-region".into());
            let result = Cleanup::new(&config, Some("test-session".into()), outcome);
            attempt.report(result.clone());
            assert_eq!(attempt.observe_cleanup().try_take().unwrap(), result);
        }
    }

    #[test]
    fn cleanup_watch_resolves_none_once_no_report_can_come() {
        let attempt = Attempt::new();
        let watch = attempt.observe_cleanup();
        assert_eq!(watch.wait_timeout(Duration::from_millis(10)), None);
        let waiter = thread::spawn(move || watch.wait());
        thread::sleep(Duration::from_millis(20));
        drop(attempt);
        assert_eq!(waiter.join().unwrap(), None);
    }

    #[test]
    fn cleanup_watch_wakes_an_awaiting_task() {
        use std::task::Wake;
        struct Flag(std::sync::atomic::AtomicBool);
        impl Wake for Flag {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let attempt = Attempt::new();
        let mut watch = attempt.observe_cleanup();
        let flag = Arc::new(Flag(false.into()));
        let waker = Waker::from(flag.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(Pin::new(&mut watch).poll(&mut cx).is_pending());
        let result = Cleanup::new(&config(), None, Outcome::MissingId);
        attempt.report(result.clone());
        assert!(flag.0.load(Ordering::SeqCst));
        assert_eq!(
            Pin::new(&mut watch).poll(&mut cx),
            Poll::Ready(Some(result))
        );
    }

    #[test]
    fn retry_needs_a_session_and_an_unconfirmed_outcome() {
        for (session, outcome, expected) in [
            (Some("s-1"), Outcome::Transient, true),
            (Some("s-1"), Outcome::AuthenticationRequired, true),
            (Some("s-1"), Outcome::Unconfirmed, true),
            (Some("s-1"), Outcome::Confirmed, false),
            (Some("s-1"), Outcome::MissingId, false),
            (None, Outcome::Unconfirmed, false),
        ] {
            let result = Cleanup::new(&config(), session.map(Into::into), outcome);
            assert_eq!(result.can_retry(), expected, "{session:?} {outcome:?}");
        }
        assert_eq!(
            Cleanup::new(&config(), None, Outcome::Unconfirmed).retry(),
            Outcome::MissingId
        );
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_classifies_completed_cli_through_watchdog() {
        for (script, timeout, expected) in [
            (
                "printf '{\"SessionId\":\"alice-123\"}'",
                SETTLE,
                Outcome::Confirmed,
            ),
            (
                "printf '{\"SessionId\":\"alice-123\"}'; exit 1",
                SETTLE,
                Outcome::Unconfirmed,
            ),
            (
                "echo 'An error occurred (AccessDeniedException) when calling the TerminateSession operation: denied' >&2; exit 1",
                SETTLE,
                Outcome::PermissionDenied,
            ),
            ("sleep 60", Duration::from_millis(100), Outcome::Transient),
        ] {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            assert_eq!(
                run_cleanup(command, "alice-123", timeout),
                expected,
                "{script}"
            );
        }
    }
    #[test]
    fn cleanup_deadline_separates_cli_timeout_from_watchdog_drain() {
        let deadline = Instant::now() + Duration::from_secs(3);
        for exited in [None, Some(deadline + Duration::from_millis(1))] {
            assert_eq!(
                cleanup_deadline(deadline, exited),
                (deadline, Outcome::Transient)
            );
        }
        let exited = deadline - Duration::from_millis(100);
        let (drain, outcome) = cleanup_deadline(deadline, Some(exited));
        assert_eq!(drain, exited + Duration::from_secs(1));
        assert!(drain > deadline);
        assert_eq!(outcome, Outcome::Unconfirmed);
        assert_eq!(
            cleanup_deadline(deadline, Some(deadline)).0,
            deadline + Duration::from_secs(1)
        );
    }
    #[test]
    fn cleanup_pipe_timeout_uses_exit_marker_recorded_during_wait() {
        use std::sync::mpsc::RecvTimeoutError;
        let command_deadline = Instant::now();
        let exited = std::cell::Cell::new(None);
        let result = receive_cleanup_pipe(
            || cleanup_deadline(command_deadline, exited.get()).0,
            |_| {
                if exited.replace(Some(command_deadline)).is_none() {
                    Err(RecvTimeoutError::Timeout)
                } else {
                    Ok("permission denied")
                }
            },
        );
        assert_eq!(result, Some("permission denied"));
    }

    #[test]
    fn cleanup_pins_error_format_with_and_without_plugin() {
        let executable = std::env::current_exe().unwrap();
        for plugin in [
            executable.clone(),
            executable.with_extension("missing-plugin"),
        ] {
            let config = Config {
                aws_cli: Some(executable.clone()),
                session_manager_plugin: Some(plugin),
                ..config()
            };
            let command = cleanup_command(&config, &[]).unwrap();
            assert_eq!(
                command
                    .get_envs()
                    .find(|(key, _)| *key == "AWS_CLI_ERROR_FORMAT")
                    .and_then(|(_, value)| value),
                Some(std::ffi::OsStr::new("legacy"))
            );
        }
    }
    #[test]
    fn cleanup_accepts_only_matching_json_response() {
        let marker = b"{\"SessionId\":\"alice-123\"}\nSSM_TUNNEL_CHILD_EXITED\n";
        assert!(cleanup_response(marker, "alice-123"));
        assert!(!cleanup_response(marker, "other-123"));
        assert!(!cleanup_response(b"{bad}", "alice-123"));
        assert!(!cleanup_response(
            b"{\"SessionId\":\"alice-123\"} trailing",
            "alice-123"
        ));
    }
    #[cfg(unix)]
    #[test]
    fn cleanup_command_does_not_require_plugin() {
        let directory =
            std::env::temp_dir().join(format!("ssm-tunnel-cleanup-command-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let aws = directory.join("aws");
        write_script(&aws, "#!/bin/sh\nprintf '{\"SessionId\":\"alice-123\"}'\n");
        let config = Config {
            aws_cli: Some(aws),
            session_manager_plugin: Some(directory.join("missing-plugin")),
            ..config()
        };
        let command = cleanup_command(&config, &[]).unwrap();
        assert_eq!(
            run_cleanup(command, "alice-123", SETTLE),
            Outcome::Confirmed
        );
        std::fs::remove_dir_all(directory).unwrap();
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
        for target in ["", "-x", "ecs:cluster", "i-nothex"] {
            assert_eq!(
                Config::new(target).validate().unwrap_err().kind(),
                ErrorKind::InvalidConfig
            );
        }
    }
    #[test]
    fn only_a_valid_stdout_bound_port_is_ready() {
        let mut out = Output::default();
        out.line("Starting session with SessionId: user-123", true);
        out.line("Port 15432 opened for sessionId user-123.", false);
        out.line("Port 0 opened for sessionId user-123.", true);
        out.line("Port 65536 opened for sessionId user-123.", true);
        assert_eq!(out.port, None);
        out.line("Port 15432 opened for sessionId user-123.", true);
        assert_eq!(out.port, Some(15432));
        out.line("Exiting session with sessionId: user-123.", true);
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
            out.line(&format!("Starting session with SessionId: {session}"), true);
            assert_eq!(out.session.as_deref(), Some(session));
            assert_eq!(out.port, None);
            let mut out = Output::default();
            let ready = format!("Port 15432 opened for sessionId {session}.");
            out.line(&ready, false);
            assert_eq!(out.port, None);
            out.line(&ready, true);
            assert_eq!(out.port, Some(15432));
            assert_eq!(out.session.as_deref(), Some(session));
        }
    }

    #[test]
    fn ssm_readiness_rejects_malformed_session_ids() {
        for session in ["", "alice db", "alice/db", "alice;db", "alice\"db"] {
            let mut out = Output::default();
            out.line(&format!("Starting session with SessionId: {session}"), true);
            out.line(&format!("Port 15432 opened for sessionId {session}."), true);
            assert_eq!(out.session, None);
            assert_eq!(out.port, None);
        }
        assert!(!valid_session_id(&"a".repeat(201)));
    }

    #[test]
    fn watchdog_exit_invalidates_readiness_before_cleanup_finishes() {
        let mut out = Output::default();
        out.line("Port 15432 opened for sessionId test-session.", true);
        out.line(EXITED, true);
        assert!(out.closed);
    }

    #[test]
    fn cli_traceback_cannot_expose_session_tokens() {
        let mut out = Output::default();
        out.line(
            "CalledProcessError: command ['plugin', 'SECRET_TOKEN'] failed",
            false,
        );
        assert!(!out.reason().contains("SECRET_TOKEN"));
        out.line("Error loading SSO Token: expired", false);
        assert!(out.reason().contains("aws sso login"));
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
    #[test]
    fn dropping_attempt_owner_cancels_its_worker() {
        let attempt = Attempt::new();
        let owner = attempt.guard();
        assert!(!attempt.is_cancelled());
        drop(owner);
        assert!(attempt.is_cancelled());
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
        let _ = writeln!(std::io::stderr(), "TargetNotConnected");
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
    use std::{fs, net::TcpStream};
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
            let plugin = root.join(PLUGIN);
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
        output
            .lock()
            .unwrap()
            .line("Starting session with SessionId: late-session", true);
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
        // The fake CLI exits 1 without printing a session ID, as the AWS CLI
        // does when StartSession is refused.
        let fixture = Fixture::new("fail");
        let watch = fixture.attempt.observe_cleanup();
        let error = Tunnel::open(&fixture.config, "db.example", 5432, &fixture.attempt)
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::Ended);
        let started = Instant::now();
        assert_eq!(watch.wait_timeout(SETTLE).map(|c| c.outcome), None);
        assert!(started.elapsed() < SETTLE, "the watch was never resolved");

        let fixture = Fixture::new("hang");
        let watch = fixture.attempt.observe_cleanup();
        let worker = {
            let (config, attempt) = (fixture.config.clone(), fixture.attempt.clone());
            thread::spawn(move || Tunnel::open(&config, "db.example", 5432, &attempt))
        };
        thread::sleep(Duration::from_millis(200));
        fixture.attempt.cancel();
        assert!(worker.join().unwrap().is_err());
        assert_eq!(cleanup_result(watch).outcome, Outcome::MissingId);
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
        let worker = {
            let (config, attempt) = (fixture.config.clone(), attempt.clone());
            thread::spawn(move || Tunnel::open(&config, "db.example", 5432, &attempt))
        };
        // Cancel mid-startup: once the fake plugin has bound, never before.
        let log = fixture.root.join("test.log");
        let deadline = Instant::now() + SETTLE;
        while !fs::read_to_string(&log).is_ok_and(|log| log.contains(" bound ")) {
            assert!(Instant::now() < deadline, "the fake plugin never started");
            thread::sleep(Duration::from_millis(20));
        }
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
