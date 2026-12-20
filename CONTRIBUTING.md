# Contributing to Unsane

Thank you for your interest in contributing!

## Setup

1. Install dependencies without running build scripts:
   ```bash
   npm install --ignore-scripts
   ```
2. Run the linter and tests:
   ```bash
   npm run lint
   npm run format:check
   npm run typecheck
   npm test
   ```
3. Build the project when needed:
   ```bash
   npm run build
   ```
4. Run the package smoke test before release-facing changes:
   ```bash
   npm run smoke:package
   ```

The build output is created in the `dist` directory. This folder is generated and
should **not** be committed. If you accidentally create it, run `npm run clean`
or simply delete the directory before committing your changes.

## Release

Use a clean `main` branch that matches `origin/main`. Replace `0.1.0` with the
new version. Run the release script locally.

```bash
bin/release.sh 0.1.0
```

The script runs the local checks and reads the release notes from the
`Unreleased` section of `CHANGELOG.md`. It creates a release branch and runs
`npm version`. This step moves the notes into a dated section.

The script opens a pull request and waits for the checks to pass. It merges
the pull request only if the release commit still matches the local commit.
The script checks that `main` contains the merge and that its second parent
is the release commit. It tags that merge even if `main` has advanced.

The script pushes the tag and creates a GitHub release. The `Publish Package`
workflow uses npm trusted publishing to publish the package.

Configure the npm package's trusted publisher to point at
`.github/workflows/publish.yml` before relying on this path.

After GitHub Actions publishes the package, verify the released artifact from
the public npm registry:

```bash
npm run verify:release -- 0.1.0
```

This checks npm metadata, installs `unsane@<version>` into a temporary consumer,
and verifies ESM, CLI, and TypeScript consumption.
