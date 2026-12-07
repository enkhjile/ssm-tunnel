//! Remote termination: running `aws ssm terminate-session` and reading what
//! it says. Never owns the local tunnel or credentials.
use crate::{
    Config, Error, OUTPUT_LIMIT, Tool, aws_command, command, executable,
    process::{self, Pipe},
    profile_and_region, without_exit_marker,
};
use std::{
    process::Command,
    thread,
    time::{Duration, Instant},
};

/// What an `aws ssm terminate-session` attempt established about the remote
/// session. Only a recognised response or diagnostic, a timeout or a missing
/// session ID picks an outcome other than [`Outcome::Unconfirmed`]; raw output
/// is never kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// A successful JSON response named the session.
    Confirmed,
    /// Credentials are missing or expired: the user must refresh them.
    AuthenticationRequired,
    /// The identity may not terminate the session: the user must fix IAM.
    PermissionDenied,
    /// A throttle, timeout or service failure worth retrying automatically.
    Transient,
    /// The session ID never arrived, so nothing could be terminated.
    MissingId,
    /// Anything else: the session may still be open.
    Unconfirmed,
}

impl Outcome {
    /// Whether a retry without user action may succeed.
    pub fn is_transient(self) -> bool {
        self == Self::Transient
    }
    /// Whether the user has to refresh credentials or permissions first.
    pub fn needs_user_action(self) -> bool {
        matches!(self, Self::AuthenticationRequired | Self::PermissionDenied)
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
    /// The configured AWS profile, which [`Cleanup::retry`] uses.
    pub profile: Option<String>,
    /// The configured AWS region, which [`Cleanup::retry`] uses.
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
    /// Runs `terminate-session` again with the original CLI and `self`'s
    /// profile and region, through the CLI's normal credential chain. Blocks
    /// for at most about four seconds. Does not update `self`.
    ///
    /// In a process that never ran
    /// [`dispatch_watchdog`](crate::dispatch_watchdog) nothing can be started,
    /// so this returns [`Outcome::Unconfirmed`].
    pub fn retry(&self) -> Outcome {
        let Some(session) = &self.session else {
            return Outcome::MissingId;
        };
        let mut config = self.config.clone();
        config.profile.clone_from(&self.profile);
        config.region.clone_from(&self.region);
        terminate(&config, session)
    }
}

// Keep the established command environment when possible, but cleanup does
// not require the Session Manager plugin itself.
fn cleanup_command(config: &Config, args: &[String]) -> Result<Command, Error> {
    command(config, args).or_else(|_| {
        let mut command = aws_command(&executable(config.aws_cli.as_deref(), Tool::Aws)?);
        command.args(args);
        Ok(command)
    })
}

fn classify(success: bool, stdout: &[u8], stderr: &[u8], session: &str) -> Outcome {
    if stdout.len() > OUTPUT_LIMIT || stderr.len() > OUTPUT_LIMIT {
        return Outcome::Unconfirmed;
    }
    if success {
        return if cleanup_response(stdout, session) {
            Outcome::Confirmed
        } else {
            Outcome::Unconfirmed
        };
    }
    let Ok(error) = std::str::from_utf8(stderr) else {
        return Outcome::Unconfirmed;
    };
    let error = without_cli_prefix(error);
    if let Some(rest) = error.strip_prefix("An error occurred (")
        && let Some((code, suffix)) =
            rest.split_once(") when calling the TerminateSession operation")
    {
        let header_matches = suffix.starts_with(':')
            || suffix
                .strip_prefix(" (reached max retries: ")
                .and_then(|rest| rest.split_once("):"))
                .is_some_and(|(count, _)| {
                    !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit())
                });
        if !header_matches {
            return Outcome::Unconfirmed;
        }
        return match code {
            "ExpiredToken"
            | "ExpiredTokenException"
            | "InvalidClientTokenId"
            | "UnrecognizedClientException"
            | "InvalidIdentityToken" => Outcome::AuthenticationRequired,
            "AccessDenied" | "AccessDeniedException" | "UnauthorizedOperation" => {
                Outcome::PermissionDenied
            }
            "Throttling"
            | "ThrottlingException"
            | "TooManyRequestsException"
            | "RequestTimeout"
            | "RequestTimeoutException"
            | "InternalServerError"
            | "InternalServerErrorException"
            | "ServiceUnavailable"
            | "ServiceUnavailableException" => Outcome::Transient,
            _ => Outcome::Unconfirmed,
        };
    }
    if credentials_missing(error) {
        Outcome::AuthenticationRequired
    } else if error.starts_with("Could not connect to the endpoint URL:")
        || error.starts_with("Connect timeout on endpoint URL:")
        || error.starts_with("Read timeout on endpoint URL:")
        || error.starts_with(
            "Connection was closed before we received a valid response from endpoint URL:",
        )
    {
        Outcome::Transient
    } else {
        Outcome::Unconfirmed
    }
}

/// `error` trimmed, without the `aws: [ERROR]:` prefix newer CLIs add.
pub(crate) fn without_cli_prefix(error: &str) -> &str {
    let error = error.trim();
    error
        .strip_prefix("aws: [ERROR]:")
        .map_or(error, str::trim_start)
}

/// Whether the CLI stopped because credentials are missing or expired, which
/// it finds out before calling AWS.
pub(crate) fn credentials_missing(error: &str) -> bool {
    error.starts_with("Unable to locate credentials.")
        || error.starts_with("Error loading SSO Token:")
        || error.starts_with("Token has expired and refresh failed")
        || error.starts_with(
            "Error when retrieving token from sso: Token has expired and refresh failed",
        )
        || error.starts_with(
            "The SSO session associated with this profile has expired or is otherwise invalid",
        )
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
    let Ok(mut process) = process::Process::spawn(command) else {
        return Outcome::Unconfirmed;
    };
    let (receive, exited) = process.read_capped();
    let success = loop {
        let (deadline, timeout_outcome) = cleanup_deadline(command_deadline, exited.get().copied());
        if Instant::now() >= deadline {
            process.stop();
            return timeout_outcome;
        }
        match process.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(_) => return Outcome::Unconfirmed,
        }
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    for _ in 0..2 {
        match receive_cleanup_pipe(
            || cleanup_deadline(command_deadline, exited.get().copied()).0,
            |timeout| receive.recv_timeout(timeout),
        ) {
            Some((Pipe::Stdout, Ok(bytes))) => stdout = bytes,
            Some((Pipe::Stderr, Ok(bytes))) => stderr = bytes,
            _ => return Outcome::Unconfirmed,
        }
    }
    classify(success, &stdout, &stderr, session)
}

pub(crate) fn terminate(config: &Config, session: &str) -> Outcome {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;
    #[cfg(unix)]
    use crate::{SETTLE, write_script};
    #[cfg(unix)]
    #[test]
    fn retry_uses_the_profile_and_region_it_shows() {
        let directory =
            std::env::temp_dir().join(format!("ssm-tunnel-retry-settings-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let aws = directory.join("aws");
        write_script(
            &aws,
            "#!/bin/sh\ncase \"$*\" in *'--profile edited --region eu-west-1'*) printf '{\"SessionId\":\"s-1\"}' ;; *) exit 1 ;; esac\n",
        );
        let config = Config {
            aws_cli: Some(aws),
            session_manager_plugin: Some(directory.join("missing-plugin")),
            profile: Some("original".into()),
            ..config()
        };
        let mut report = Cleanup::new(&config, Some("s-1".into()), Outcome::Transient);
        assert_eq!(report.retry(), Outcome::Unconfirmed);
        report.profile = Some("edited".into());
        report.region = Some("eu-west-1".into());
        assert_eq!(report.retry(), Outcome::Confirmed);
        std::fs::remove_dir_all(directory).unwrap();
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
    fn start_and_cleanup_pin_error_format_with_and_without_plugin() {
        let executable = std::env::current_exe().unwrap();
        let format = |command: Command| {
            command
                .get_envs()
                .find(|(key, _)| *key == "AWS_CLI_ERROR_FORMAT")
                .and_then(|(_, value)| value.map(std::ffi::OsStr::to_owned))
        };
        let legacy = Some(std::ffi::OsString::from("legacy"));
        for plugin in [
            executable.clone(),
            executable.with_extension("missing-plugin"),
        ] {
            let config = Config {
                aws_cli: Some(executable.clone()),
                session_manager_plugin: Some(plugin.clone()),
                ..config()
            };
            assert_eq!(format(cleanup_command(&config, &[]).unwrap()), legacy);
            // A start needs the plugin, and reads a refusal from stderr.
            if plugin == executable {
                assert_eq!(format(command(&config, &[]).unwrap()), legacy);
            }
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
    fn cleanup_classifies_only_recognized_failures() {
        for (diagnostic, expected) in [
            (
                "An error occurred (ExpiredTokenException) when calling the TerminateSession operation: secret",
                Outcome::AuthenticationRequired,
            ),
            (
                "An error occurred (AccessDeniedException) when calling the TerminateSession operation: secret",
                Outcome::PermissionDenied,
            ),
            (
                "An error occurred (ThrottlingException) when calling the TerminateSession operation: secret",
                Outcome::Transient,
            ),
            (
                "Could not connect to the endpoint URL: https://example.test",
                Outcome::Transient,
            ),
            (
                "Error when retrieving credentials from custom-process: AccessDeniedException network timeout",
                Outcome::Unconfirmed,
            ),
            ("arbitrary authentication timeout", Outcome::Unconfirmed),
        ] {
            assert_eq!(classify(false, b"", diagnostic.as_bytes(), "s-1"), expected);
        }
    }
    #[test]
    fn cleanup_accepts_cli_prefix_and_numeric_retry_suffix_only() {
        for prefix in ["", "aws: [ERROR]: "] {
            for suffix in [
                "",
                " (reached max retries: 1)",
                " (reached max retries: 12)",
            ] {
                for (code, expected) in [
                    ("ExpiredTokenException", Outcome::AuthenticationRequired),
                    ("AccessDeniedException", Outcome::PermissionDenied),
                    ("InternalServerError", Outcome::Transient),
                    ("UnknownError", Outcome::Unconfirmed),
                ] {
                    let error = format!(
                        "{prefix}An error occurred ({code}) when calling the TerminateSession operation{suffix}: private details"
                    );
                    assert_eq!(
                        classify(false, b"", error.as_bytes(), "s-1"),
                        expected,
                        "{prefix}/{code}/{suffix}"
                    );
                }
            }
            let error = format!("{prefix}Could not connect to the endpoint URL: private endpoint");
            assert_eq!(
                classify(false, b"", error.as_bytes(), "s-1"),
                Outcome::Transient
            );
        }
        for header in [
            "StartSession operation:",
            "TerminateSession operation (reached max retries: ):",
            "TerminateSession operation (reached max retries: many):",
            "TerminateSession operation (reached max retries: -1):",
            "TerminateSession operation extra:",
        ] {
            let error = format!(
                "aws: [ERROR]: An error occurred (InternalServerError) when calling the {header} private details"
            );
            assert_eq!(
                classify(false, b"", error.as_bytes(), "s-1"),
                Outcome::Unconfirmed
            );
        }
    }
    #[test]
    fn cleanup_confirmation_requires_success_and_matching_bounded_json() {
        let good = br#"{"SessionId":"s-1"}"#;
        assert_eq!(classify(true, good, b"", "s-1"), Outcome::Confirmed);
        for (success, stdout) in [
            (false, good.as_slice()),
            (true, br#"{"SessionId":"s-2"}"#.as_slice()),
            (true, b"garbage".as_slice()),
        ] {
            assert_eq!(classify(success, stdout, b"", "s-1"), Outcome::Unconfirmed);
        }
        assert_eq!(
            classify(true, &vec![b' '; 16385], b"", "s-1"),
            Outcome::Unconfirmed
        );
    }
    #[test]
    fn only_transient_failures_retry_without_the_user() {
        for outcome in [
            Outcome::Confirmed,
            Outcome::AuthenticationRequired,
            Outcome::PermissionDenied,
            Outcome::Transient,
            Outcome::MissingId,
            Outcome::Unconfirmed,
        ] {
            assert_eq!(outcome.is_transient(), outcome == Outcome::Transient);
            assert_eq!(
                outcome.needs_user_action(),
                matches!(
                    outcome,
                    Outcome::AuthenticationRequired | Outcome::PermissionDenied
                )
            );
        }
    }
}
