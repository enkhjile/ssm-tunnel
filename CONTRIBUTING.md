# Contributing

## Tests

`cargo test` uses fake AWS tools only, with no credentials or network.

- Most unit tests use fixtures (shell scripts, and copies of the test binary
  that take their role in a constructor before libtest starts), so they run on
  macOS and glibc Linux. Windows runs the rest, plus its own watchdog and job
  object tests.
- `tests/e2e` runs the `tunnel` example as a real consumer, on every
  platform, against copies of its own test binary standing in for `aws` and
  `session-manager-plugin`. Its `main` runs libtest-mimic (`harness = false`)
  only after a copy has had the chance to take its role.
- `cargo test --test e2e -- --ignored` runs `live_aws_round_trip`
  against real AWS: set `SSM_TUNNEL_LIVE_TARGET`, `SSM_TUNNEL_LIVE_HOST` and
  `SSM_TUNNEL_LIVE_PORT` (optionally `SSM_TUNNEL_LIVE_PROFILE` and
  `SSM_TUNNEL_LIVE_REGION`) to a managed instance and a TCP service it can
  reach. It uses the installed tools and your AWS credentials.

## Releasing

Releases are made by [semantic-release](https://semantic-release.gitbook.io/)
(`.releaserc.json`) in the `release` job of CI, after every other job passes
on a push to `main`. Write commits as
[Conventional Commits](https://www.conventionalcommits.org/): while the crate
is 0.x, `fix:`, `perf:`, `feat:` and reverts release a patch, and a breaking
change (`!` or a `BREAKING CHANGE:` footer) releases a minor version,
following Cargo's rule that the minor number is the breaking one in 0.x
(delete the `releaseRules` at 1.0). Other types release nothing. The job tags `v*`, publishes to
crates.io and makes a GitHub release.

Nothing is committed back. The version in `Cargo.toml` stays
`0.0.0-semantically-released`, as semantic-release suggests; the job sets the
real one only in its own checkout before publishing, so the tags and
crates.io are the record of versions. The release notes live only in the
GitHub releases.

crates.io is reached through
[trusted publishing](https://crates.io/docs/trusted-publishing), so no token
is stored. Trusted publishing needs the crate to exist, so the first version
is published by hand, from a clean checkout of `main`:

1. Set `version = "0.1.0"` in `Cargo.toml` without committing it, run
   `cargo publish --allow-dirty`, then `git checkout Cargo.toml Cargo.lock`.
2. `git tag v0.1.0` and push the tag. Without it semantic-release would treat
   the next release as the first and call it 1.0.0.
3. Make the GitHub release for `v0.1.0`, for example with
   `gh release create v0.1.0 --title v0.1.0 --notes "First release."`.
4. On crates.io, under the crate's settings, add a trusted publisher: this
   repository, workflow `ci.yml`, environment `release`.

## License

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in ssm-tunnel by you, as defined in the Apache-2.0
license, shall be dual licensed under MIT OR Apache-2.0, without any
additional terms or conditions.
