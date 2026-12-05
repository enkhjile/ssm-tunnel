//! End-to-end tests: the `tunnel` example runs as a real consumer, through
//! its own `main`, against fake `aws` and `session-manager-plugin` tools.
//! No AWS credentials or network are used. `live_aws_round_trip` is the
//! opt-in check against a real managed instance (`--ignored`).
//!
//! The fakes are copies of this binary, which picks its role from the name it
//! runs under. That is why it has its own small runner (`harness = false`):
//! libtest would start before the fake could take over.
use ssm_tunnel::{Attempt, Config, Tunnel};
use std::{
    ffi::OsStr,
    io::{BufRead, BufReader, Write},
    net::{SocketAddr, TcpStream},
    panic,
    path::PathBuf,
    process::{Child, Command, ExitCode, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

mod fake;

/// Set to a file path, it turns this binary into a consumer that never calls
/// `dispatch_watchdog` and appends a line to that file each time it starts.
const WITHOUT_HOOK: &str = "SSM_TUNNEL_E2E_WITHOUT_HOOK";

type Test = (&'static str, fn());
/// Each test function with its name, written once.
macro_rules! tests {
    ($($test:ident),* $(,)?) => {
        &[$((stringify!($test), $test as fn())),*]
    };
}
const TESTS: &[Test] = tests![
    opens_and_closes_through_main,
    killing_the_consumer_releases_listener_and_descendants,
    a_consumer_without_the_hook_gets_a_clear_error_not_a_second_copy,
    startup_failure_is_classified_without_raw_output,
    remote_termination_failures_are_reported_after_local_release,
];
const IGNORED: &[Test] = tests![live_aws_round_trip];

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
    run_tests(&args)
}

/// Understands the arguments `cargo test` and nextest pass: name filters,
/// `--exact`, `--ignored`, `--include-ignored` and `--list`. Others are
/// accepted and ignored.
fn run_tests(args: &[String]) -> ExitCode {
    let flag = |name: &str| args.iter().any(|arg| arg == name);
    let filters: Vec<&str> = args
        .iter()
        .filter(|arg| !arg.starts_with('-'))
        .map(String::as_str)
        .collect();
    let chosen = |name: &str| {
        filters.is_empty()
            || filters.iter().any(|filter| {
                if flag("--exact") {
                    name == *filter
                } else {
                    name.contains(filter)
                }
            })
    };
    let pool: Vec<&Test> = if flag("--ignored") {
        IGNORED.iter().collect()
    } else if flag("--include-ignored") {
        TESTS.iter().chain(IGNORED).collect()
    } else {
        TESTS.iter().collect()
    };
    let selected: Vec<&Test> = pool.into_iter().filter(|(name, _)| chosen(name)).collect();
    if flag("--list") {
        for (name, _) in &selected {
            println!("{name}: test");
        }
        return ExitCode::SUCCESS;
    }
    println!("\nrunning {} tests", selected.len());
    let mut failed = Vec::new();
    for (name, test) in &selected {
        let result = panic::catch_unwind(*test);
        println!(
            "test {name} ... {}",
            if result.is_ok() { "ok" } else { "FAILED" }
        );
        if result.is_err() {
            failed.push(*name);
        }
    }
    let passed = selected.len() - failed.len();
    if failed.is_empty() {
        println!("\ntest result: ok. {passed} passed; 0 failed\n");
        ExitCode::SUCCESS
    } else {
        println!("\nfailures:\n    {}", failed.join("\n    "));
        println!(
            "\ntest result: FAILED. {passed} passed; {} failed\n",
            failed.len()
        );
        ExitCode::FAILURE
    }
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
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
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

/// Reads the child's stdout lines as they come, without blocking the test.
fn lines(child: &mut Child) -> mpsc::Receiver<String> {
    let (send, receive) = mpsc::channel();
    let stdout = child.stdout.take().unwrap();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if send.send(line).is_err() {
                break;
            }
        }
    });
    receive
}
fn expect(lines: &mpsc::Receiver<String>, prefix: &str) -> String {
    let line = lines
        .recv_timeout(Duration::from_secs(30))
        .unwrap_or_else(|_| panic!("no {prefix:?} line"));
    assert!(line.starts_with(prefix), "{line:?} is not {prefix:?}");
    line[prefix.len()..].trim().to_owned()
}
fn wait_closed(address: SocketAddr, within: Duration) {
    let deadline = Instant::now() + within;
    while TcpStream::connect_timeout(&address, Duration::from_millis(200)).is_ok() {
        assert!(Instant::now() < deadline, "{address} still accepts");
        thread::sleep(Duration::from_millis(20));
    }
}
/// Fails unless every process in `pids` is gone by `deadline`.
#[cfg(unix)]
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
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn opens_and_closes_through_main() {
    let tools = Tools::new("open");
    let mut child = tools.example(&[]).spawn().unwrap();
    let out = lines(&mut child);
    let address: SocketAddr = expect(&out, "ready ").parse().unwrap();
    assert!(address.ip().is_loopback());
    assert_eq!(expect(&out, "read "), "fake-db");
    assert_eq!(expect(&out, "cleanup "), "Confirmed fake-session-1");
    assert!(child.wait().unwrap().success());
    wait_closed(address, Duration::from_secs(3));
    let events = tools.events();
    assert!(
        events.iter().any(|e| e == "terminate fake-session-1"),
        "{events:?}"
    );
    #[cfg(unix)]
    wait_dead(
        &tools.pids(),
        Instant::now() + Duration::from_secs(3),
        "outlived the tunnel",
    );
}

fn killing_the_consumer_releases_listener_and_descendants() {
    let tools = Tools::new("kill");
    let mut child = tools.example(&["--hold"]).spawn().unwrap();
    let out = lines(&mut child);
    let address: SocketAddr = expect(&out, "ready ").parse().unwrap();
    expect(&out, "read ");
    expect(&out, "holding");
    let pids = tools.pids();
    assert_eq!(pids.len(), 2, "fake CLI and plugin: {:?}", tools.events());
    #[cfg(unix)]
    assert!(pids.iter().all(|&pid| alive(pid)));
    assert!(TcpStream::connect(address).is_ok());

    // SIGKILL on Unix, TerminateProcess on Windows: no destructor runs.
    child.kill().unwrap();
    child.wait().unwrap();
    #[cfg(unix)]
    let killed = Instant::now();
    wait_closed(address, Duration::from_secs(3));
    #[cfg(unix)]
    wait_dead(&pids, killed + Duration::from_secs(3), "outlived its owner");
}

fn a_consumer_without_the_hook_gets_a_clear_error_not_a_second_copy() {
    let tools = Tools::new("hook");
    let runs = tools.root.join("runs");
    let output = Command::new(std::env::current_exe().unwrap())
        .env(WITHOUT_HOOK, &runs)
        .env("SSM_TUNNEL_E2E_AWS", &tools.aws)
        .env("SSM_TUNNEL_E2E_PLUGIN", &tools.plugin)
        .env("FAKE_AWS_STATE", &tools.root)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("dispatch_watchdog"), "{stderr}");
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
    let output = tools
        .example(&[])
        .env("FAKE_AWS_START", "fail")
        .output()
        .unwrap();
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
        let mut child = tools
            .example(&[])
            .env("FAKE_AWS_TERMINATE", behaviour)
            .spawn()
            .unwrap();
        let out = lines(&mut child);
        let address: SocketAddr = expect(&out, "ready ").parse().unwrap();
        expect(&out, "read ");
        // The listener goes before AWS answers, however long that takes.
        wait_closed(address, Duration::from_secs(3));
        assert_eq!(expect(&out, "cleanup "), expected);
        assert!(child.wait().unwrap().success());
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
    let mut child = command.stdout(Stdio::piped()).spawn().unwrap();
    let out = lines(&mut child);
    let address: SocketAddr = expect(&out, "ready ").parse().unwrap();
    expect(&out, "read ");
    let cleanup = expect(&out, "cleanup ");
    assert!(cleanup.starts_with("Confirmed "), "{cleanup}");
    assert!(child.wait().unwrap().success());
    wait_closed(address, Duration::from_secs(3));
}
