# Contributing

## Tests

`cargo test` uses fake AWS tools only, with no credentials or network.

- The unit tests use Unix shell scripts that re-execute the test binary, which
  dispatches before libtest through a constructor on macOS and glibc Linux.
- `tests/end_to_end` runs the `tunnel` example as a real consumer, on every
  platform, against copies of its own test binary standing in for `aws` and
  `session-manager-plugin`. Its `main` runs libtest-mimic (`harness = false`)
  only after a copy has had the chance to take its role.
- `cargo test --test end_to_end -- --ignored` runs `live_aws_round_trip`
  against real AWS: set `SSM_TUNNEL_LIVE_TARGET`, `SSM_TUNNEL_LIVE_HOST` and
  `SSM_TUNNEL_LIVE_PORT` (optionally `SSM_TUNNEL_LIVE_PROFILE` and
  `SSM_TUNNEL_LIVE_REGION`) to a managed instance and a TCP service it can
  reach. It uses the installed tools and your AWS credentials.

## Releasing

Releases are made by [semantic-release](https://semantic-release.gitbook.io/)
(`.releaserc.yaml`) in the `release` job of CI, after every other job passes
on a push to `main`. Write commits as
[Conventional Commits](https://www.conventionalcommits.org/): while the crate
is 0.x, `fix:` and `feat:` release a patch, and a breaking change (`!` or a
`BREAKING CHANGE:` footer) releases a minor version. Other types release
nothing. The job updates `CHANGELOG.md`, the crate version and
`Cargo.lock`, pushes a `chore(release)` commit and a `v*` tag, publishes to
crates.io and makes a GitHub release.

crates.io is reached through
[trusted publishing](https://crates.io/docs/trusted-publishing), so no token
is stored. Trusted publishing needs the crate to exist, so the first version
is published by hand:

1. `cargo publish -p ssm-tunnel` (0.1.0), from a clean checkout of `main`.
2. `git tag v0.1.0` and push it with `main`. Without that tag semantic-release
   would treat the next release as the first and call it 1.0.0.
3. On crates.io, under the crate's settings, add a trusted publisher: this
   repository, workflow `ci.yml`, environment `release`.
4. If `main` is protected, let GitHub Actions push the release commit.

## License

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in ssm-tunnel by you, as defined in the Apache-2.0
license, shall be dual licensed under MIT OR Apache-2.0, without any
additional terms or conditions.
