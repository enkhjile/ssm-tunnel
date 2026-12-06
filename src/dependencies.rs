//! Local tool checks. No credentials or AWS API calls are needed. Each probe
//! runs under the same watchdog as a tunnel, so a hung tool and its
//! descendants end with the probe or with its owner.
use crate::{OUTPUT_LIMIT, Tool};
use std::{
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

/// What a probe found for one tool.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Status {
    /// The tool answered as expected, at this path.
    Found(PathBuf),
    /// No such tool on `PATH` or at the configured path.
    Missing,
    /// The path runs something other than the expected tool; says which to pick.
    WrongExecutable(String),
    /// The tool could not be checked; says why.
    Unavailable(String),
}

/// Checks the AWS CLI and the Session Manager plugin, in that order in the
/// result: each at its explicit path when one is given, otherwise found on
/// `PATH`. Each `--version` probe is bounded to three seconds; the two run at
/// once.
pub fn check(aws: Option<&Path>, plugin: Option<&Path>) -> [Status; 2] {
    let result = thread::scope(|scope| {
        let plugin = scope.spawn(|| check_tool(plugin, Tool::Plugin, VERSION_CHECK));
        let aws = check_tool(aws, Tool::Aws, VERSION_CHECK);
        [
            aws,
            plugin
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic)),
        ]
    });
    #[cfg(windows)]
    if let [Status::Found(aws), Status::Found(plugin)] = &result
        && let Err(error) = super::windows_plugin_lookup(aws, plugin)
    {
        return [result[0].clone(), Status::Unavailable(error.to_string())];
    }
    result
}

/// How long `--version` may take before the tool counts as unavailable.
const VERSION_CHECK: Duration = Duration::from_secs(3);

fn check_tool(explicit: Option<&Path>, tool: Tool, timeout: Duration) -> Status {
    if explicit.is_some_and(|path| !path.is_absolute()) {
        return Status::Unavailable("Choose an absolute executable path.".into());
    }
    let choose = || format!("Choose the {} executable.", tool.name());
    if tool == Tool::Plugin && explicit.is_some_and(|path| !tool.is_named_by(path)) {
        return Status::WrongExecutable(choose());
    }
    let Ok(path) = super::executable(explicit, tool) else {
        return Status::Missing;
    };
    match probe(&path, tool, timeout) {
        Ok(true) => Status::Found(path),
        Ok(false) => {
            Status::WrongExecutable(format!("Not recognized as {}. {}", tool.label(), choose()))
        }
        Err(message) => Status::Unavailable(message.into()),
    }
}

fn probe(path: &Path, tool: Tool, timeout: Duration) -> Result<bool, &'static str> {
    let mut command = crate::aws_command(path);
    command.arg("--version");
    // Reuse the tunnel watchdog so timeout and owner exit clean up descendants
    // too, including Windows children born before a job could be assigned.
    let mut process = super::process::Process::spawn(command).map_err(|error| {
        if super::process::NotDispatched::is(&error) {
            super::process::NotDispatched::MESSAGE
        } else {
            "Could not start. Check executable permissions and installation."
        }
    })?;
    // The deadline below also covers reaching the pipes' end.
    let (receive, _) = process.read_capped();
    let deadline = Instant::now() + timeout;
    loop {
        match process.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err(
                        "Version check failed. Repair the installation or choose another executable.",
                    );
                }
                let mut recognized = false;
                for _ in 0..2 {
                    let (_, bytes) = receive
                        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                        .map_err(|_| "Version check timed out while reading output.")?;
                    let bytes = bytes.map_err(|_| "Could not read executable version output.")?;
                    if bytes.len() > OUTPUT_LIMIT {
                        return Err("Version output was too large. Choose the correct executable.");
                    }
                    recognized |= version_matches(tool, &bytes);
                }
                return Ok(recognized);
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => {
                process.stop();
                return Err(
                    "Version check timed out or could not complete. Check the installation and try again.",
                );
            }
        }
    }
}

// AWS CLI v1 can report its version on stderr; v2 uses stdout. The plugin
// prints only a four-part version, so its executable-name check also matters.
fn version_matches(tool: Tool, bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let text = crate::without_exit_marker(text);
    let numeric_version = |version: &str, parts: usize| {
        let mut count = 0;
        version.split('.').all(|part| {
            count += 1;
            !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
        }) && count == parts
    };
    match tool {
        Tool::Aws => text
            .split_whitespace()
            .next()
            .and_then(|word| word.strip_prefix("aws-cli/"))
            .is_some_and(|version| numeric_version(version, 3)),
        Tool::Plugin => numeric_version(text, 4),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SETTLE;
    #[cfg(unix)]
    use crate::{exits_within, write_script};
    #[test]
    fn ssm_dependency_paths_do_not_fall_back() {
        assert_eq!(
            check_tool(
                Some(&std::env::temp_dir().join("definitely-missing-ssm-tunnel-tool/aws")),
                Tool::Aws,
                SETTLE
            ),
            Status::Missing
        );
        assert!(matches!(
            check_tool(Some(Path::new("relative/aws")), Tool::Aws, SETTLE),
            Status::Unavailable(_)
        ));
        assert!(matches!(
            check_tool(
                Some(&std::env::temp_dir().join("wrong-plugin")),
                Tool::Plugin,
                SETTLE
            ),
            Status::WrongExecutable(_)
        ));
    }
    #[cfg(unix)]
    #[test]
    fn ssm_dependency_rejects_wrong_tools_even_when_they_exit_successfully() {
        let root =
            std::env::temp_dir().join(format!("ssm-tunnel-probe-identity-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        for tool in [Tool::Aws, Tool::Plugin] {
            let path = root.join(tool.name());
            for output in [
                "",
                "2.0.77\nabcdef123456\narm64",
                "Cursor 2.0.77",
                "aws-cli/not-a-version",
                "1.2.3",
            ] {
                write_script(&path, &format!("#!/bin/sh\nprintf '%s\\n' '{output}'\n"));
                assert!(
                    matches!(
                        check_tool(Some(&path), tool, SETTLE),
                        Status::WrongExecutable(_)
                    ),
                    "{tool:?} accepted {output:?}"
                );
            }
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ssm_dependency_version_formats_are_tool_specific() {
        for (tool, output, expected) in [
            (
                Tool::Aws,
                "aws-cli/2.15.9 Python/3.11.6 Darwin/22.6.0 exe/x86_64 prompt/off\n",
                true,
            ),
            (
                Tool::Aws,
                "aws-cli/1.32.0 Python/3.11.6 Linux/6.1 botocore/1.34.0\r\n",
                true,
            ),
            (
                Tool::Aws,
                "aws-cli/2.15.9 Python/3.11.6 Windows/10 exe/AMD64\r\n",
                true,
            ),
            (Tool::Aws, "aws-cli/not-a-version", false),
            (Tool::Aws, "not-aws-cli/2.15.9", false),
            (Tool::Aws, "1.2.707.0", false),
            (Tool::Plugin, "1.2.707.0\r\n", true),
            (Tool::Plugin, "1.3.0.0\n", true),
            (Tool::Plugin, "1.2.707.0\nSSM_TUNNEL_CHILD_EXITED\n", true),
            (Tool::Plugin, "SSM_TUNNEL_CHILD_EXITED\n", false),
            (Tool::Plugin, "1.2.707", false),
            (Tool::Plugin, "1.2.707.0\nother tool", false),
            (Tool::Plugin, "aws-cli/2.15.9", false),
        ] {
            assert_eq!(
                version_matches(tool, output.as_bytes()),
                expected,
                "{tool:?}: {output}"
            );
        }
        assert!(!version_matches(Tool::Aws, &[0xff]));
    }

    #[cfg(unix)]
    #[test]
    fn ssm_dependency_probe_validates_stdout_stderr_and_exit_status() {
        let root =
            std::env::temp_dir().join(format!("ssm-tunnel-probe-output-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        for (tool, output) in [
            (Tool::Aws, "aws-cli/2.15.9 Python/3.11.6 Darwin/22.6.0"),
            (Tool::Aws, "aws-cli/1.32.0 Python/3.11.6 Linux/6.1"),
            (Tool::Plugin, "1.2.707.0"),
        ] {
            let path = root.join(tool.name());
            for stream in ["1", "2"] {
                for exit in [0, 1] {
                    write_script(
                        &path,
                        &format!(
                            "#!/bin/sh\n[ \"$1\" = --version ] || exit 1\nprintf '%s\\n' '{output}' >&{stream}\nexit {exit}\n"
                        ),
                    );
                    let result = check_tool(Some(&path), tool, SETTLE);
                    assert_eq!(
                        matches!(result, Status::Found(_)),
                        exit == 0,
                        "{tool:?}, stream {stream}, exit {exit}: {result:?}"
                    );
                }
            }
        }
        // Both pipes must be drained without unbounded allocation or blocking.
        let path = root.join("aws");
        write_script(
            &path,
            "#!/bin/sh\nprintf 'aws-cli/2.15.9\\n'\nhead -c 100000 /dev/zero\nhead -c 100000 /dev/zero >&2\n",
        );
        assert!(matches!(
            check_tool(Some(&path), Tool::Aws, SETTLE),
            Status::Unavailable(_)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn ssm_dependency_timeout_stops_descendants() {
        let root =
            std::env::temp_dir().join(format!("ssm-tunnel-probe-tree-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("aws");
        let pid_file = root.join("child-pid");
        write_script(
            &path,
            &format!(
                "#!/bin/sh\nsleep 60 &\necho $! > '{}'\nwait\n",
                pid_file.display()
            ),
        );
        // The script never answers, so the limit only has to cover starting
        // it and writing the pid on a busy machine.
        assert!(probe(&path, Tool::Aws, Duration::from_secs(4)).is_err());
        let pid: i32 = std::fs::read_to_string(&pid_file)
            .expect("probe descendant did not start; cleanup was not tested")
            .trim()
            .parse()
            .unwrap();
        assert!(
            exits_within(pid, Duration::from_secs(3)),
            "probe descendant survived timeout"
        );
        std::fs::remove_dir_all(root).unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn ssm_dependency_probe_checks_exit_and_timeout() {
        let root = std::env::temp_dir().join(format!("ssm-tunnel-probe-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("aws");
        // A script that answers may be slow to start on a busy machine, so its
        // limit is generous; the one that never answers shows the probe gives
        // up at its own limit rather than the script's.
        let answers = Duration::from_secs(10);
        let never_answers = Duration::from_millis(200);
        let cases = [
            (
                "[ \"$1\" = --version ] && echo aws-cli/2.15.9",
                answers,
                true,
            ),
            ("exit 1", answers, false),
            ("exec sleep 30", never_answers, false),
        ];
        for (script, limit, healthy) in cases {
            write_script(&path, &format!("#!/bin/sh\n{script}\n"));
            let began = Instant::now();
            let result = probe(&path, Tool::Aws, limit);
            assert_eq!(result.is_ok(), healthy, "{script}: {result:?}");
            // Stopping the script is allowed a moment past the limit.
            assert!(began.elapsed() < limit + Duration::from_secs(2), "{script}");
        }
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(matches!(
            check_tool(Some(&path), Tool::Aws, SETTLE),
            Status::Unavailable(_)
        ));
        std::fs::remove_dir_all(root).unwrap();
    }
}
