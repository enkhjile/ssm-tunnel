// semantic-release. main only tags prereleases (v0.2.0-main.1); the release
// branch tags the stable version, publishes it to crates.io and makes its
// GitHub release with notes. The plugins are picked per branch because the
// cargo plugin has no switch that skips publishing.
const stable = process.env.GITHUB_REF === 'refs/heads/release';

export default {
  branches: ['release', { name: 'main', prerelease: 'main' }],
  preset: 'conventionalcommits',
  // Cargo's rule for 0.x: the minor number is the breaking one, so a
  // breaking change bumps minor and a feature bumps patch. Delete at 1.0.
  releaseRules: [
    { breaking: true, release: 'minor' },
    { type: 'feat', release: 'patch' },
  ],
  plugins: [
    '@semantic-release/commit-analyzer',
    ...(stable
      ? [
          '@semantic-release/release-notes-generator',
          '@semantic-release-cargo/semantic-release-cargo',
          // The job may write only contents: no comments, labels or
          // failure issues.
          [
            '@semantic-release/github',
            { successCommentCondition: false, failCommentCondition: false },
          ],
        ]
      : []),
  ],
};
