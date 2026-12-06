# ssm-tunnel

AWS Systems Manager remote-host port forwarding
(`AWS-StartPortForwardingSessionToRemoteHost`) through the user's installed
AWS CLI and Session Manager plugin, with a supervised process tree and
reported remote cleanup.

Credentials stay with the CLI: the crate never reads, stores or exports them,
and neither the CLI's environment nor its raw output is logged or returned.
Only classified diagnostics reach an `Error` or a `Cleanup`.

## Usage

```rust,no_run
use ssm_tunnel::{Attempt, Config, Tunnel};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // First thing in main: this process may be the tunnel's watchdog.
    if let Some(code) = ssm_tunnel::dispatch_watchdog() {
        std::process::exit(code);
    }
    let mut config = Config::new("i-0123456789abcdef0");
    config.region = Some("eu-west-1".into()); // optional, as are profile and tool paths
    let attempt = Attempt::new();
    let tunnel = Tunnel::open(&config, "db.internal", 5432, &attempt)?;
    let local = tunnel.local_addr()?; // 127.0.0.1:<port the plugin bound>
    println!("connect to {local}, verifying TLS against db.internal");
    attempt.finish()?; // the handshake succeeded: cancelling no longer applies
    let cleanup = attempt.observe_cleanup();
    drop(tunnel); // its processes are told to stop; nothing waits
    if let Some(report) = cleanup.wait_timeout(Duration::from_secs(10)) {
        println!("remote termination: {:?}", report.outcome);
    }
    Ok(())
}
```

[`examples/tunnel.rs`](https://github.com/enkhjile/ssm-tunnel/blob/main/examples/tunnel.rs)
is the same flow as a command-line program:

```sh
cargo run --example tunnel -- --target i-0123456789abcdef0 --host db.internal --port 5432
```

## Attempts

An `Attempt` is one try at connecting. It opens at most one tunnel (a second
`open` fails with `ErrorKind::AttemptInUse`), so its cleanup report cannot be
replaced by another tunnel's. `cancel` works during startup and after
readiness until `finish`; when it returns, the tunnel's processes have been
told to stop. Cancelling one attempt never touches another, even with the
same settings. `observe_cleanup` resolves with the remote termination outcome
whether `open` succeeded, failed or was cancelled, including when the session
ID arrived after startup ended, and with `None` once no report can come:
`open` failed before starting anything, the CLI ended on its own without a
session ID and said AWS refused to start the session (so there is none to
end), or every clone of the attempt was dropped with no report waiting.
`Outcome::is_transient` separates a retry-worthy failure from one that needs
the user (`needs_user_action`: credentials, permissions).

## Boundary

The crate owns: finding `aws` and `session-manager-plugin`, invoking the CLI
with argument vectors and JSON parameters (`localPortNumber=0`), treating the
plugin's `Port N opened` stdout line as the only readiness signal, the
watchdog, cancellation, liveness (`Tunnel::local_addr`), classified
diagnostics, and remote termination outcomes (`Outcome`, `Cleanup::retry`).

The consumer owns: saved settings, any protection against falling back to a
direct connection, the connection made through the tunnel (its handshake, TLS
identity and any IAM token name the original host and port, never the
loopback address), retry scheduling, and how cleanup notices are shown.

Raw CLI output is kept out because a traceback can contain the plugin's argv
and session token.

## The watchdog

Each CLI runs under a watchdog that is the consumer's own executable,
re-executed with `SSM_TUNNEL_WATCHDOG` set. The integration is an **explicit
early-entry hook**: `ssm_tunnel::dispatch_watchdog()` must be the first thing
`main` does, before threads, a GUI or an async runtime start. It returns
`None` in every process but the watchdog. Opening a tunnel or probing tools
in a process where it never ran fails with an error naming the hook; without
that check the re-executed copy would run the consumer's own `main` again (a
second app window, in a GUI app) and the tunnel would fail as if AWS were
misconfigured. `Cleanup::retry` there starts nothing and returns
`Outcome::Unconfirmed`.

- **Unix:** the watchdog's stdin is a pipe only the owner holds. EOF (the owner
  dropped the tunnel, or died in any way, including `SIGKILL`) sends `SIGTERM`
  to the CLI's process group, then `SIGKILL` to whatever is left after at most
  500 ms. The watchdog and the CLI each lead their own process group, so a
  terminal's group signal to the owner does not take the watchdog down before
  it can clean up.
- **Windows:** the watchdog puts itself in a kill-on-close Job Object before it
  starts the CLI, so the CLI and plugin are members from birth, and its exit
  ends them.
- Dependency probes (`dependencies::check`) run under the same watchdog.

A packaged helper binary was the alternative. It was not chosen because it
needs to be found at run time and shipped beside every consumer, while the
hook costs one line and keeps the watchdog the same version as its owner.

A consumer that spawns other children should route them through
`ssm_tunnel::spawn`, which serializes spawns under one process-wide lock: on
macOS a child forked by another thread at the wrong moment inherits the
watchdog's pipe and keeps it from seeing EOF.

## License

Licensed under either of

- Apache License, Version 2.0 ([`LICENSE-APACHE`](https://github.com/enkhjile/ssm-tunnel/blob/main/LICENSE-APACHE)
  or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([`LICENSE-MIT`](https://github.com/enkhjile/ssm-tunnel/blob/main/LICENSE-MIT)
  or <https://opensource.org/licenses/MIT>)

at your option.

## Contributing

How the tests run and how releases are made:
[`CONTRIBUTING.md`](https://github.com/enkhjile/ssm-tunnel/blob/main/CONTRIBUTING.md).
