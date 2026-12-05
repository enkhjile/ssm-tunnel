//! Stand-ins for `aws` and `session-manager-plugin`: the test binary, copied
//! to those names, runs these instead of the tests. They talk to no AWS
//! service.
//!
//! Like the real pair, `aws ssm start-session` runs the plugin found on PATH
//! and waits for it, and the plugin binds the loopback listener, so the
//! listener lives in a grandchild of the watchdog. Every process records its
//! pid under `FAKE_AWS_STATE`, so a test can check that none outlives its
//! owner.
//!
//! - `FAKE_AWS_START`: `ready` (default), `hang` (bind, never report), `fail`.
//! - `FAKE_AWS_TERMINATE`: `ok` (default), `denied`, `throttled`, `hang`.
use std::{
    io::Write,
    net::TcpListener,
    path::PathBuf,
    process::{Command, ExitCode, Stdio},
    time::Duration,
};

const SESSION: &str = "fake-session-1";

fn record(line: &str) {
    if let Some(dir) = std::env::var_os("FAKE_AWS_STATE") {
        let path = PathBuf::from(dir).join("events");
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Runs the stand-in `name` names, or returns `None` for any other name.
pub fn run(name: &str, args: &[String]) -> Option<ExitCode> {
    if name == "session-manager-plugin" {
        return Some(plugin(args));
    }
    if name != "aws" {
        return None;
    }
    Some(match args.first().map(String::as_str) {
        Some("--version") => {
            println!("aws-cli/2.99.0 Python/3.12.0 Fake/1.0 exe/fake");
            ExitCode::SUCCESS
        }
        Some("ssm") => match args.get(1).map(String::as_str) {
            Some("start-session") => start_session(),
            Some("terminate-session") => terminate_session(args),
            _ => ExitCode::from(2),
        },
        _ => ExitCode::from(2),
    })
}

fn start_session() -> ExitCode {
    record(&format!("cli {}", std::process::id()));
    let behaviour = std::env::var("FAKE_AWS_START").unwrap_or_else(|_| "ready".into());
    if behaviour == "fail" {
        eprintln!("An error occurred (TargetNotConnected) when calling the StartSession operation");
        return ExitCode::FAILURE;
    }
    println!("Starting session with SessionId: {SESSION}");
    let _ = std::io::stdout().flush();
    // The real CLI finds the plugin on PATH, which ssm-tunnel puts the
    // selected plugin's directory first on.
    let exe = format!("session-manager-plugin{}", std::env::consts::EXE_SUFFIX);
    let plugin = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|dir| dir.join(&exe))
            .find(|p| p.is_file())
    });
    let Some(plugin) = plugin else {
        eprintln!("SessionManagerPlugin is not found");
        return ExitCode::FAILURE;
    };
    match Command::new(plugin)
        .args(["fake-session", SESSION])
        .stdin(Stdio::null())
        .status()
    {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

fn plugin(args: &[String]) -> ExitCode {
    if args.first().map(String::as_str) == Some("--version") {
        println!("1.2.707.0");
        return ExitCode::SUCCESS;
    }
    record(&format!("plugin {}", std::process::id()));
    let listener = match TcpListener::bind("127.0.0.1:0") {
        Ok(listener) => listener,
        Err(_) => return ExitCode::FAILURE,
    };
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
    record(&format!("listening {port}"));
    if std::env::var("FAKE_AWS_START").as_deref() != Ok("hang") {
        println!("Port {port} opened for sessionId {SESSION}.");
        let _ = std::io::stdout().flush();
    }
    for mut stream in listener.incoming().flatten() {
        let _ = stream.write_all(b"fake-db\n");
    }
    ExitCode::SUCCESS
}

fn terminate_session(args: &[String]) -> ExitCode {
    let session = args
        .iter()
        .position(|a| a == "--session-id")
        .and_then(|i| args.get(i + 1))
        .cloned()
        .unwrap_or_default();
    record(&format!("terminate {session}"));
    match std::env::var("FAKE_AWS_TERMINATE").as_deref() {
        Ok("denied") => {
            eprintln!(
                "An error occurred (AccessDeniedException) when calling the TerminateSession operation: denied"
            );
            ExitCode::FAILURE
        }
        Ok("throttled") => {
            eprintln!(
                "An error occurred (ThrottlingException) when calling the TerminateSession operation: slow down"
            );
            ExitCode::FAILURE
        }
        Ok("hang") => {
            std::thread::sleep(Duration::from_secs(60));
            ExitCode::FAILURE
        }
        _ => {
            println!("{{\"SessionId\":\"{session}\"}}");
            ExitCode::SUCCESS
        }
    }
}
