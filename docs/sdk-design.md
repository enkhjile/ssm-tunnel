# Design: optional AWS SDK support

Status: proposal, not built. Written 2026-12-15 against `main` at `329144b` (0.1.3).

**In short:** add a Cargo feature, `sdk`. When an app turns it on, the crate calls
`StartSession` and `TerminateSession` itself using `aws-sdk-ssm`, then starts
`session-manager-plugin` directly. The watchdog, `Attempt`, `Tunnel` and the
cleanup reports keep the same shape. Apps that leave the feature off get exactly
today's crate.

## Why only as an option

No AWS SDK implements the protocol the plugin speaks (a WebSocket to the SSM
message gateway, with its own framing, acknowledgements and handshake). So the
plugin stays either way; the SDK can only replace the AWS CLI.

What the SDK path gains:

- Typed AWS errors instead of matching the CLI's error text.
- No Python start-up: each start and cleanup is about 0.5–1 s faster.
- Users install one tool (the plugin) instead of two.

What it costs:

- Credentials load inside the app's own process. Today they stay inside the
  CLI's, and the README promises the crate never reads them.
- Over a hundred crates, including tokio and an HTTP stack, instead of
  `serde_json` and platform bindings.
- The SDK's credential loading can lag behind new AWS CLI features (SSO,
  `credential_process`, assumed roles). When it does, a tunnel fails where
  `aws` works.

So the CLI stays the default, and the SDK path is opt-in.

## What changes and what stays

| Part | CLI path (today, default) | SDK path (`sdk` feature) |
|---|---|---|
| Start a session | `aws ssm start-session` | `client.start_session()` |
| Session ID | Read from the CLI's output | In the `StartSession` response |
| Run the tunnel | The CLI starts the plugin | The crate starts the plugin |
| Watchdog, process-group kill, Windows job object | Same | Same; it watches the plugin instead of the CLI |
| "Ready" signal | Plugin prints `Port N opened…` | Same line, same code |
| End the session | `aws ssm terminate-session` + `classify()` | `client.terminate_session()` + typed errors |
| Tools users install | CLI and plugin | Plugin only |

## Public API

```rust
#[non_exhaustive]
pub enum Backend { Cli, #[cfg(feature = "sdk")] Sdk }

pub struct Config { /* … */ pub backend: Backend }  // Backend::Cli by default
```

- **The app picks the path at runtime.** Even with the feature on, an app can
  still use the CLI. That matters as a fallback when the SDK can't load a
  credential setup that the CLI handles.
- **Adding a public field to `Config` breaks callers** that build it with a
  struct literal. So this ships as 0.2.0 unless `Config` is already
  `#[non_exhaustive]`.
- **`Tunnel::open` stays a blocking call.** Nothing async leaks into the API.

## The start, step by step (new `src/sdk.rs`)

1. **Load the AWS config** with `aws_config::defaults(BehaviorVersion::latest())`,
   using the profile and region from `Config`. Build an SSM client. Map errors:
   - a missing profile or region → `InvalidConfig`;
   - missing credentials → a new `ErrorKind::Credentials`, or `Ended` with a
     reason.
2. **Call `StartSession`** on a worker thread. `open` waits on it with the loop
   it already has, so `cancel()` and the startup timeout still work. There is
   one race: a call that succeeds after the user cancelled has opened a
   session, so the worker terminates it right away. The CLI path has the same
   race today, but it's hidden inside the CLI.
3. **Start the plugin through the watchdog**, with the same arguments the AWS
   CLI uses (`awscli/customizations/sessionmanager.py`), in this order:

   ```
   session-manager-plugin AWS_SSM_START_SESSION_RESPONSE <region> StartSession <profile or ""> <request JSON> <endpoint URL>
   ```

   - The env var `AWS_SSM_START_SESSION_RESPONSE` holds
     `{SessionId, TokenValue, StreamUrl}`. That keeps the session token out of
     the process list, where any local user could read it with `ps`.
   - The CLI only uses the env var when the plugin's version is above
     **1.2.497.0**. Older plugins get the JSON as an argument. Do the same
     check with the existing `dependencies::probe`, and refuse plugins that
     are too old rather than putting the token in argv.
   - Pass the profile name too. The plugin loads credentials itself when a
     session uses KMS encryption.
4. **Store the session ID in `Output` straight away.** From then on, `Drop`
   always has an ID to terminate.
5. **If the plugin fails to start, terminate the session before returning the
   error.** The CLI does the same when the plugin is missing.

`Output::line` stays, but only its plugin parts run in this path: the
`Port … opened` line, `Exiting session`, and the destination-port diagnostic.

## Cleanup

`cleanup::terminate` and `Cleanup::retry` pick the path from `Config::backend`.
The SDK path calls `terminate_session` with a 10 s timeout and maps the result
to the existing `Outcome` values:

| SDK result | `Outcome` |
|---|---|
| OK, and the response names the session | `Confirmed` |
| No credentials, or `ExpiredToken`, or `UnrecognizedClient` | `AuthenticationRequired` |
| `AccessDeniedException` | `PermissionDenied` |
| Throttling, timeout, or a 5xx error | `Transient` |
| Anything else | `Unconfirmed` |

`MissingId` can't happen on this path once `StartSession` has returned.

## Async runtime

The SDK needs tokio. Each SDK call builds a small single-thread runtime with
`Builder::new_current_thread().enable_all()` and blocks on it, always on a
thread the crate owns. So it never panics with "runtime inside a runtime",
even when the app calls `open` from async code. That costs about a millisecond
per call, which is nothing next to the network round trip. There's no shared
runtime and no new public types.

## Dependencies (`Cargo.toml`)

```toml
[features]
sdk = ["dep:aws-config", "dep:aws-sdk-ssm", "dep:aws-smithy-http-client", "dep:tokio"]

[dependencies]
aws-config  = { version = "1", optional = true, default-features = false, features = ["rt-tokio", "sso", "credentials-process"] }
aws-sdk-ssm = { version = "1", optional = true, default-features = false, features = ["rt-tokio"] }
aws-smithy-http-client = { version = "1", optional = true, features = ["rustls-ring"] }
tokio = { version = "1", optional = true, features = ["rt"] }
```

- **No C builds.** Turning off `default-https-client` keeps out `aws-lc-rs`,
  which needs a C compiler. The crate then passes in a client built with
  `Builder::new().tls_provider(tls::Provider::Rustls(CryptoMode::Ring)).build_https()`.
- **`sso` and `credentials-process`** are on by default in `aws-config`. With
  `default-features = false` they have to be turned back on by hand, as above.

## CI and policy costs

- **Minimum Rust version (MSRV).** The SDK needs Rust **1.94.1** and keeps
  moving to two releases behind the latest stable. The crate needs 1.88 today.
  Keep the `msrv` job without the feature, and document a separate, higher
  minimum for `sdk`.
- **The minimal-versions job** will almost certainly break on the SDK's
  dependency tree. Run it without the feature.
- **New jobs:** clippy and tests with `--features sdk` on all three platforms.
  Build time rises a lot, mostly from `aws-sdk-ssm`.
- **Tests:** the SDK client takes an HTTP client you supply, so give it a fake
  one that serves canned `StartSession` and `TerminateSession` responses. Point
  it at the existing fake plugin script. Then the SDK path is tested end to end
  without AWS.
- **README:** in SDK mode credentials load inside the app's own process. Say
  that right next to the "never reads, stores or exports" promise.

## Size

**Adds** about 250–350 lines (`sdk.rs`, the path switch in `cleanup.rs`, the
plugin version check) and about 150 lines of tests.

**Deletes nothing while both paths exist.** If the SDK later became the only
path, roughly 350 lines of non-test code would go, plus their tests:

- most of `cleanup.rs`: `classify`, `run_cleanup`, the deadline and pipe
  helpers, `credentials_missing`, `without_cli_prefix`;
- the guessing at the start: `start_refused`, the parsing of
  `Starting session with SessionId`, `cleanup_session`, and most of
  `diagnostic()`;
- in `dependencies.rs`, the check for the `aws` tool.

## When to build it

About a day of work and a permanently heavier CI, in exchange for one less
tool for users to install. Build it once users report that installing the AWS
CLI is a real hurdle, or the error-text matching starts breaking on new CLI
versions.

## Facts to re-check before building

These were true on 2026-12-15 and drift over time:

- The plugin argument order, the env var name, and the 1.2.497.0 version cut-off
  (`awscli/customizations/sessionmanager.py`).
- The SDK's MSRV (`awslabs/aws-sdk-rust` README).
- The feature names `rustls-ring` (`aws-smithy-http-client`) and
  `sso` / `credentials-process` / `default-https-client` (`aws-config`).
