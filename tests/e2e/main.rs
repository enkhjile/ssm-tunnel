//! End-to-end tests: the `tunnel` example runs as a real consumer, through
//! its own `main`, against fake `aws` and `session-manager-plugin` tools.
//! No AWS credentials or network are used. `live_aws_round_trip` is the
//! opt-in check against a real managed instance (`--ignored`).
//!
//! The fakes are copies of this binary, which picks its role from the name it
//! runs under. That is why it runs libtest-mimic from its own `main`
//! (`harness = false`): libtest would parse a fake's arguments as its own.
use libtest_mimic::{Arguments, Trial};
use ssm_tunnel::{Attempt, Config, Tunnel};
use std::{
    ffi::OsStr,
    io::{BufRead, BufReader, Write},
    net::{SocketAddr, TcpStream},
    path::PathBuf,
    process::{Child, Command, ExitCode, ExitStatus, Output, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

mod fake;

/// Set to a file path, it turns this binary into a consumer that never calls
/// `dispatch_watchdog` and appends a line to that file each time it starts.
const WITHOUT_HOOK: &str = "SSM_TUNNEL_E2E_WITHOUT_HOOK";

macro_rules! trial {
    ($test:ident) => {
        Trial::test(stringify!($test), || {
            $test();
            Ok(())
        })
    };
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let exe = std::env::current_exe().unwrap();
    let name = exe.file_stem().and_then(OsStr::to_str).unwrap_or_default();
    if let Some(code) = fake::run(name, &args) {
        return code;
    }
    if let Some(runs) = std::env::var_os(WITHOUT_HOOK) {
        return consumer_without_hook(&runs);
    }
    let trials = vec![
        trial!(opens_and_closes_through_main),
        trial!(killing_the_consumer_releases_listener_and_descendants),
        trial!(a_consumer_without_the_hook_gets_a_clear_error_not_a_second_copy),
        trial!(startup_failure_is_classified_without_raw_output),
        trial!(remote_termination_failures_are_reported_after_local_release),
        trial!(live_aws_round_trip).with_ignored_flag(true),
    ];
    libtest_mimic::run(&Arguments::from_args(), trials).exit_code()
}

/// A consumer that forgot the hook. If the crate re-executed it as a
/// watchdog anyway, its `main` would run again and `runs` would show it.
fn consumer_without_hook(runs: &OsStr) -> ExitCode {
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(runs)
    {
        let _ = writeln!(file, "main {}", std::process::id());
    }
    let mut config = Config::new("i-0123456789abcdef0");
    config.aws_cli = std::env::var_os("SSM_TUNNEL_E2E_AWS").map(PathBuf::from);
    config.session_manager_plugin = std::env::var_os("SSM_TUNNEL_E2E_PLUGIN").map(PathBuf::from);
    let [aws, _] = ssm_tunnel::dependencies::check(config.aws_cli.as_deref(), None);
    eprintln!("probe: {aws:?}");
    match Tunnel::open(&config, "db.internal", 5432, &Attempt::new()) {
        Ok(_) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The `tunnel` example, which `cargo test` builds into
/// `target/<profile>/examples`. This binary sits somewhere below
/// `target/<profile>` (in `deps`, or deeper under Cargo's newer build
/// directory layout), so the nearest ancestor with the example is the one.
fn example() -> PathBuf {
    let name = format!("tunnel{}", std::env::consts::EXE_SUFFIX);
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .map(|dir| dir.join("examples").join(&name))
        .find(|path| path.is_file())
        .unwrap_or_else(|| {
            panic!(
                "no examples/{name} above {}: run `cargo test`, which builds the examples",
                exe.display()
            )
        })
}

/// A scratch directory holding copies of this binary as `aws` and
/// `session-manager-plugin`, where the fakes also record what they did.
struct Tools {
    root: PathBuf,
    aws: PathBuf,
    plugin: PathBuf,
}
impl Tools {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "ssm-tunnel-e2e-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let suffix = std::env::consts::EXE_SUFFIX;
        let aws = bin.join(format!("aws{suffix}"));
        let plugin = bin.join(format!("session-manager-plugin{suffix}"));
        // Each copy picks its role from the name it runs under; a link is
        // enough for the second name.
        std::fs::copy(std::env::current_exe().unwrap(), &aws).unwrap();
        std::fs::hard_link(&aws, &plugin).unwrap();
        Self { root, aws, plugin }
    }
    fn example(&self, extra: &[&str]) -> Command {
        let mut command = Command::new(example());
        command
            .args(["--target", "i-0123456789abcdef0", "--host", "db.internal"])
            .args(["--port", "5432", "--region", "eu-west-1"])
            .arg("--aws")
            .arg(&self.aws)
            .arg("--plugin")
            .arg(&self.plugin)
            .args(extra)
            .env("FAKE_AWS_STATE", &self.root)
            .stdin(Stdio::null());
        command
    }
    fn events(&self) -> Vec<String> {
        std::fs::read_to_string(self.root.join("events"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
    fn pids(&self) -> Vec<u32> {
        self.events()
            .iter()
            .filter_map(|line| {
                let (role, pid) = line.split_once(' ')?;
                matches!(role, "cli" | "plugin").then(|| pid.parse().ok())?
            })
            .collect()
    }
}
impl Drop for Tools {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A spawned process, killed if the test ends before it does, so a failed
/// test leaves nothing running.
struct Running {
    child: Child,
    lines: mpsc::Receiver<String>,
}
impl Running {
    /// Spawns `command` through `ssm_tunnel::spawn`, since the tests spawn
    /// from several threads at once, reading its stdout lines as they come.
    /// Its stderr is passed through, so a failure shows why.
    fn start(command: &mut Command) -> Self {
        let mut child = ssm_tunnel::spawn(command.stdout(Stdio::piped())).unwrap();
        let (send, lines) = mpsc::channel();
        let stdout = child.stdout.take().unwrap();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Self { child, lines }
    }
    /// The rest of the next line, which must start with `prefix`.
    fn expect(&self, prefix: &str) -> String {
        let line = self
            .lines
            .recv_timeout(Duration::from_secs(30))
            .unwrap_or_else(|_| panic!("no {prefix:?} line"));
        assert!(line.starts_with(prefix), "{line:?} is not {prefix:?}");
        line[prefix.len()..].trim().to_owned()
    }
    fn wait(&mut self) -> ExitStatus {
        self.child.wait().unwrap()
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
/// Runs `command` to the end, capturing both streams.
fn output(command: &mut Command) -> Output {
    ssm_tunnel::spawn(command.stdout(Stdio::piped()).stderr(Stdio::piped()))
        .unwrap()
        .wait_with_output()
        .unwrap()
}
fn wait_closed(address: SocketAddr, within: Duration) {
    let deadline = Instant::now() + within;
    while TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_ok() {
        assert!(Instant::now() < deadline, "{address} still accepts");
        thread::sleep(Duration::from_millis(20));
    }
}
/// Fails unless every process in `pids` is gone by `deadline`.
fn wait_dead(pids: &[u32], deadline: Instant, what: &str) {
    for &pid in pids {
        while alive(pid) {
            assert!(Instant::now() < deadline, "{pid} {what}");
            thread::sleep(Duration::from_millis(20));
        }
    }
}
#[cfg(unix)]
fn alive(pid: u32) -> bool {
    // SAFETY: signal 0 only checks that the process exists.
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}
#[cfg(windows)]
fn alive(pid: u32) -> bool {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, WAIT_TIMEOUT},
        System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject},
    };
    // SAFETY: the handle is checked before use and closed once.
    unsafe {
        let process = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if process.is_null() {
            return false;
        }
        let running = WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
        CloseHandle(process);
        running
    }
}

fn opens_and_closes_through_main() {
    let tools = Tools::new("open");
    let mut example = Running::start(&mut tools.example(&[]));
    let address: SocketAddr = example.expect("ready ").parse().unwrap();
    assert!(address.ip().is_loopback());
    assert_eq!(example.expect("read "), "fake-db");
    assert_eq!(example.expect("cleanup "), "Confirmed fake-session-1");
    assert!(example.wait().success());
    wait_closed(address, Duration::from_secs(3));
    let events = tools.events();
    assert!(
        events.iter().any(|e| e == "terminate fake-session-1"),
        "{events:?}"
    );
    wait_dead(
        &tools.pids(),
        Instant::now() + Duration::from_secs(3),
        "outlived the tunnel",
    );
}

fn killing_the_consumer_releases_listener_and_descendants() {
    let tools = Tools::new("kill");
    let mut example = Running::start(&mut tools.example(&["--hold"]));
    let address: SocketAddr = example.expect("ready ").parse().unwrap();
    example.expect("read ");
    example.expect("holding");
    let pids = tools.pids();
    assert_eq!(pids.len(), 2, "fake CLI and plugin: {:?}", tools.events());
    assert!(pids.iter().all(|&pid| alive(pid)));
    assert!(TcpStream::connect(address).is_ok());

    // SIGKILL on Unix, TerminateProcess on Windows: no destructor runs.
    example.child.kill().unwrap();
    example.wait();
    let killed = Instant::now();
    wait_closed(address, Duration::from_secs(3));
    wait_dead(&pids, killed + Duration::from_secs(3), "outlived its owner");
}

fn a_consumer_without_the_hook_gets_a_clear_error_not_a_second_copy() {
    let tools = Tools::new("hook");
    let runs = tools.root.join("runs");
    let output = output(
        Command::new(std::env::current_exe().unwrap())
            .env(WITHOUT_HOOK, &runs)
            .env("SSM_TUNNEL_E2E_AWS", &tools.aws)
            .env("SSM_TUNNEL_E2E_PLUGIN", &tools.plugin)
            .env("FAKE_AWS_STATE", &tools.root)
            .stdin(Stdio::null()),
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    let probe = stderr.lines().find(|line| line.starts_with("probe: "));
    assert!(
        probe.is_some_and(|line| line.contains("dispatch_watchdog")),
        "{stderr}"
    );
    let error = stderr.lines().find(|line| line.starts_with("error: "));
    assert!(
        error.is_some_and(|line| line.contains("dispatch_watchdog")),
        "{stderr}"
    );
    let runs = std::fs::read_to_string(runs).unwrap();
    assert_eq!(
        runs.lines().count(),
        1,
        "main ran again as a watchdog: {runs}"
    );
    assert!(
        tools.events().is_empty(),
        "the CLI ran: {:?}",
        tools.events()
    );
}

fn startup_failure_is_classified_without_raw_output() {
    let tools = Tools::new("fail");
    let output = output(tools.example(&[]).env("FAKE_AWS_START", "fail"));
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("SSM session ended before it was ready")
            && stderr.contains("The SSM target is not connected"),
        "{stderr}"
    );
    assert!(!stderr.contains("StartSession operation"), "{stderr}");
}

fn remote_termination_failures_are_reported_after_local_release() {
    for (behaviour, expected) in [
        ("denied", "PermissionDenied fake-session-1"),
        ("throttled", "Transient fake-session-1"),
        ("hang", "Transient fake-session-1"),
    ] {
        let tools = Tools::new(behaviour);
        let mut example = Running::start(tools.example(&[]).env("FAKE_AWS_TERMINATE", behaviour));
        let address: SocketAddr = example.expect("ready ").parse().unwrap();
        example.expect("read ");
        // The listener goes before AWS answers, however long that takes.
        wait_closed(address, Duration::from_secs(3));
        assert_eq!(example.expect("cleanup "), expected);
        assert!(example.wait().success());
    }
}

/// `SSM_TUNNEL_LIVE_TARGET`, `_HOST` and `_PORT` (and optionally `_PROFILE`
/// and `_REGION`) name a real managed instance and a TCP service it can
/// reach. The installed `aws` and `session-manager-plugin` are used.
fn live_aws_round_trip() {
    let var = |name: &str| std::env::var(format!("SSM_TUNNEL_LIVE_{name}")).ok();
    let (target, host, port) = (
        var("TARGET").expect("SSM_TUNNEL_LIVE_TARGET"),
        var("HOST").expect("SSM_TUNNEL_LIVE_HOST"),
        var("PORT").expect("SSM_TUNNEL_LIVE_PORT"),
    );
    let mut command = Command::new(example());
    command.args(["--target", &target, "--host", &host, "--port", &port]);
    for (flag, value) in [("--profile", var("PROFILE")), ("--region", var("REGION"))] {
        if let Some(value) = value {
            command.args([flag, &value]);
        }
    }
    let mut example = Running::start(&mut command);
    let address: SocketAddr = example.expect("ready ").parse().unwrap();
    example.expect("read ");
    let cleanup = example.expect("cleanup ");
    assert!(cleanup.starts_with("Confirmed "), "{cleanup}");
    assert!(example.wait().success());
    wait_closed(address, Duration::from_secs(3));
}
