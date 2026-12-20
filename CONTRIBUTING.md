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

## Parser checks

Run `npm run test:html5lib` to compare tokens and sanitized fragments
with the pinned test cases. Read the [conformance matrix](test/corpus/html5lib-deviations.md)
before you change an expected result.

The [WHATWG data](https://html.spec.whatwg.org/entities.json) and its
[license](test/corpus/whatwg-LICENSE.txt) are in `test/corpus`. To update
the table, review the new data and check its SHA-256 checksum. Update
`whatwg-entities.json.txt` and the checksum in `scripts/generate-entities.mjs`.
Run `npm run generate:entities` and review the result. Run
`npm run check:entities` to check the generated file without a download.

Run these checks after you change the parser.

```sh
npm run test:runtimes
npm run test:resources
npm run test:browser
npm run test:fuzz
npm run test:mutation
npm run analyze-size
npm run benchmark
npm run benchmark:compare
```

The runtime test gets pinned versions of Deno, Bun and workerd through
`npm exec`. The Worker runs locally with external requests disabled. The
resource test limits V8 old space to 96 MiB for selected large inputs. This
limit does not apply to all process memory. See the [benchmark method](benchmarks/README.md)
for process memory and throughput measurements.

## Release

Before the first release, use [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/).
Use the package owner account to check the settings. If the publisher is
missing, run the second command. Approve the request on npm.

```sh
npx --yes npm@11 trust list unsane
npx --yes npm@11 trust github unsane --repo=mpopv/unsane --file=publish.yml --allow-publish
```

Use the workflow file name without its directory. Leave the environment
field empty. The workflow only needs permission to publish the package.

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
workflow builds the archive from the release commit. A separate job checks
the SHA-512 digest and publishes the archive with provenance. Only that job
can request an identity token. A third job waits up to seven minutes for
npm to list the version. It checks the public archive digest and tests a
clean installation.

Check all three jobs. If npm rejects the upload, check the publisher settings
and the public version. If that version is absent, run the failed jobs again
while the archive is available. If only verification failed, run that check
again.

After GitHub Actions publishes the package, verify the released artifact from
the public npm registry:

```bash
npm run verify:release -- 0.1.0
```

This checks npm metadata, installs `unsane@<version>` into a temporary consumer,
and verifies ESM, CLI, and TypeScript consumption.
