# Changelog

## Unreleased

## 0.3.2 (2026-12-20)

### Fixes

- The parser now reads quoted attributes on the start and end tags of discarded elements. A `>` in a quoted value cannot end the tag.
- The parser keeps double-escaped script text inside the discarded script.
- The parser now tracks nested SVG and MathML elements with the same name. It ignores apparent end tags in CDATA sections, comments and quoted attributes. A slash in an unquoted attribute value no longer closes a foreign element.
- The [conformance tests](https://github.com/mpopv/unsane/blob/main/test/corpus/html5lib-deviations.md) now cover all 6,806 HTML records across six tokenizer start states. All 7,032 HTML token checks pass. Separate tests check the four XML inputs under HTML rules.
- All 6,690 data-state records now have DOM checks. The 116 additional checks cover unsupported names and `plaintext`. The name and control character rules stay the same.

## 0.3.1 (2026-12-20)

### Fixes

- The tokenizer now replaces NUL with U+FFFD in tag names, attribute names and attribute values. The sanitizer still removes attributes that contained a raw NUL.
- The tree builder now decides when to discard an element and its content. The tokenizer can report the `plaintext` start tag. The sanitizer still removes it and all subsequent input.
- All 6,690 html5lib data-state token checks now pass. The [conformance report](https://github.com/mpopv/unsane/blob/main/test/corpus/html5lib-deviations.md) explains the 80 intentional DOM differences. Chromium, Firefox and WebKit tests check each one.

## 0.3.0 (2026-12-20)

### Breaking changes

- The sanitizer throws a `RangeError` above 1,024 open elements or 256 attributes on one tag. These limits apply even with `maxInputLength: Infinity`.
- `decode()` supports all 2,231 HTML named reference spellings. For example, `&eacute;` now becomes `é`. Attribute values use the HTML attribute rules.
- The sanitizer writes literal ampersands as `&amp;`. It converts CR and CRLF in the input to LF and keeps `&#13;` as a character reference.
- Only ASCII letters change case in tag and attribute names. The policy rejects names with unsupported characters.

### Parser and tests

- The tokenizer sends each token to a separate tree builder. The parser keeps a final `</` as text. It treats `</br>` as a line break when the policy permits `br`. An unsupported name such as `title.card` no longer causes loss of the following text.
- The parser finds both comment endings in one scan. CI checks large inputs with a V8 old space limit of 96 MiB.
- The [conformance matrix](https://github.com/mpopv/unsane/blob/main/test/corpus/html5lib-deviations.md) covers 6,690 html5lib data-state cases. The tests check each known difference.
- Runtime checks cover Node.js, Deno, Bun and Cloudflare workerd. Browser checks cover Chromium, Firefox and WebKit.
- The size report measures the generated character table separately. It adds about 12 KiB with gzip. The full bundle limit with gzip is now 18 KiB.
- The [comparison benchmark](https://github.com/mpopv/unsane/blob/main/benchmarks/README.md) checks output, throughput and peak memory for Unsane, sanitize-html and DOMPurify with jsdom.
- The npm workflow isolates the publish step and checks the archive digest before and after publication.

## 0.2.0 (2026-12-20)

### Breaking changes

- Both sanitizer entry points now reject unknown options and unsupported tag or attribute names with a `TypeError`. Check the [configuration rules](https://github.com/mpopv/unsane#configuration-errors) before you update.
- Use a non-negative safe integer or `Infinity` for `maxInputLength`. An invalid limit causes a `RangeError` when the sanitizer reads the options.

### Fixes

- The parser keeps link destinations, image sources, and other values when HTML whitespace occurs before or after `=`.
- Text attributes keep HTML whitespace and Unicode joining characters. For example, `alt="👩‍💻"` and `alt="می‌روم"` keep their full values.
- Links with `target="_blank"` now get the required link relations even if the original `rel` has no value.
- The parser keeps whitespace in text and code blocks. It handles incomplete comments, processing instructions, stray angle brackets, and attribute separators more consistently.
- Unsane removes protocol-relative URLs that use backslashes. It preserves named references in URLs when they cannot change the protocol or host check.
- Only the first occurrence of a duplicate attribute counts. The parser removes `plaintext` and all subsequent input.
- Named character references that match inherited object keys no longer cause errors. Removing a tag or control character no longer joins two parts of a reference.
- `encode()` with `encodeEverything` processes complete Unicode code points and line breaks.

### Verification and release

- The test suite now checks browser content, resolved URLs, and the compiled ES modules in Chromium, Firefox, and WebKit. It includes 90 html5lib tokenizer cases and mutation tests for the parser.
- The fuzz test checks the output size before it processes escaped text a second time.
- The size report shows the full bundle and a build with only `sanitize`. The full bundle limits are 10 KiB minified, 5 KiB with gzip, and 4.5 KiB with Brotli.
- The release script tags the verified merge commit of the release pull request. Later changes to the default branch stay out of the release.
- Updated development dependencies. The library still has no runtime dependencies.

## 0.1.0 (2026-08-04)

### Breaking Changes

- Removed the CommonJS build and `require` export; Unsane is now an ESM-only package for Node.js 22 and later.
- Removed the unused object-shaped `Sanitizer` interface and the internal-only
  `EncodeOptions.escapeOnly` switch; use the exported `CompiledSanitizer` type
  and `escape()` function directly.
- Removed `id` from the default global attribute allowlist to avoid named DOM
  property collisions. Custom policies can still opt in explicitly.

### Fixes

- Fixed raw-text closing-tag detection so prefixes such as `</scriptx>` cannot
  terminate a skipped `<script>` element and leak its contents.
- Applied URL protocol validation to legacy and custom-allowlisted URL-bearing
  attributes such as `background`, `dynsrc`, and `lowsrc`.
- Preserved browser-recognized named references and applied HTML numeric
  replacement rules during sanitizer normalization.
- Added safe `rel="noopener noreferrer"` hardening for links emitted with `target="_blank"`.
- Added configurable input-length guardrails through `maxInputLength`.
- Hardened URL attribute filtering by decoding entity-obfuscated protocols, blocking protocol-relative URLs, and avoiding generic text heuristics for otherwise safe URLs.
- Preserved explicit empty attribute values separately from boolean attributes.
- Normalized custom sanitizer tag and attribute allowlists to lowercase before matching.
- Fixed CLI execution on Node 18 by using a `.js` bin target while preserving the `unsane` command name.
- Fixed size analysis to inspect the current `dist/` runtime import closure instead of stale `dist/src/` paths.
- Clarified that URL protocols are intentionally fixed to Unsane's conservative allowlist rather than configurable through an `allowedProtocols` option.
- Raised the documented Node.js support floor to `>=22`, matching supported upstream release lines and CI coverage.

### Improvements

- Separated policy compilation, attribute capability enforcement, and raw-text
  scanning from the tokenizer, and expanded mutation coverage across those
  security-critical modules and entity handling with a 90% repository gate,
  replacing a misleading 100% score over one helper file.
- Removed dead dangerous-content heuristics, duplicate tests, an unused
  minifier dependency, and redundant npm package exclusions.
- Added repository-wide formatting and test/tooling type checks, grouped weekly
  dependency updates, and zero-vulnerability lockfile refreshes.
- Made release commits roll the Unreleased changelog into a dated version
  section, reject untracked files, and merge through protected-main pull
  requests before tagging.
- Consolidated CI so quality gates build once and reuse current artifacts while
  supported Node versions retain unit/build coverage.
- Recalibrated the Brotli runtime ceiling to 3.75 KiB after the entity,
  tree-repair, raw-text, and capability hardening; the 10 KiB minified and 4
  KiB gzip ceilings remain unchanged.
- Fused URL entity decoding, control detection, and whitespace removal, and combined text control filtering with escaping to avoid repeated full-input scans.
- Reduced sanitizer allocation by slicing text and attribute values from the source only when each token closes, with a direct plain-text path that bypasses markup parsing.
- Precompiled the default sanitizer policy and added `createSanitizer()` for callers that reuse custom policies across many inputs.
- Added changelog-derived release notes, `npm publish --dry-run`, and post-release npm artifact verification to the release flow.
- Pinned GitHub Actions by commit, bounded workflow concurrency/runtime, enforced release tag/version equality, and wired registry verification into publishing.
- Added performance regression coverage for large fragments, deep nesting, and large attribute payloads.
- Expanded malformed parser coverage with browser-reparse invariants.
- Renamed older coverage-oriented tests around observable sanitizer behavior.
- Refreshed development dependencies to clear the npm audit report while keeping the Vite/Vitest toolchain on the Node 18-compatible line.
- Made `npm run build` clean `dist/` before compiling so stale generated files cannot leak into package checks.
- Added exact packed-file assertions and TypeScript consumer validation to the package smoke test.
- Added a release-triggered npm publish workflow for trusted publishing / OIDC and hardened the local release script around the full verification gate.
- Added dependency review and runtime size budget enforcement, while keeping the repository compatible with GitHub's CodeQL default setup.
- Strengthened CI to run lint, tests, build, size analysis, package dry-run checks, and package-consumption smoke tests on supported development Node versions.
- Added a corpus-style security regression suite for executable-output invariants.
- Added deterministic generated-input sanitizer fuzz coverage.
- Broadened differential sanitizer checks to assert hostile-input invariants against DOMPurify and `sanitize-html`.
- Simplified inert text handling to decode and escape text directly without a misleading dangerous-word pass.

## 0.0.19 (2025-10-22)

### Security Improvements

- Added OWASP-vector sanitizer coverage and differential checks against DOMPurify and `sanitize-html`.
- Migrated ESLint configuration to flat config and refreshed security documentation.
- Hardened malformed-markup handling in sanitizer tests and implementation.

## 0.0.18 (2025-10-22)

### Fixes

- Fixed CI and lint compatibility with the current ESLint dependency stack.

## 0.0.17 (2025-10-22)

### Changes

- Release metadata update only.

## 0.0.16 (2025-10-22)

### Changes

- Release metadata update only.

## 0.0.15 (2025-10-22)

### Improvements

- Added Node.js engine metadata and documented the Node.js requirement.
- Added the `unsane` CLI for stdin-to-stdout sanitization.
- Added npm package file controls and stopped tracking generated `dist/` output.
- Added initial GitHub Actions CI coverage for linting and tests.
- Fixed CommonJS build output paths and release build compatibility.

## 0.0.14 (2025-03-04)

### Changes

- Removed DOMPurify adapter and compatibility tests

## 0.0.13 (2025-02-27)

### Fixes

- Fixed CommonJS compatibility issues with import paths
- Improved compatibility test suite for CJS environments
- Added proper module exports for both ESM and CJS usage patterns

## 0.0.12 (2025-02-26)

### Security Updates

- Updated dependencies to fix esbuild CORS vulnerability (GHSA-67mh-4wv8-2f99)
- Updated vitest to latest version

## 0.0.11 (2025-02-26)

### Simplifications

- Removed configuration options for selfClosing and transformText
- Always uses self-closing tags for void elements
- Removed text transformation capability for simplified API
- Reduced library size by removing unused options

## 0.0.10 (2025-02-26)

### Security Improvements

- Switched to a protocol allowlist approach instead of a blocklist for URLs
- Added tests for protocol allowlisting to prevent bypassing URL filters
- Only http, https, mailto, tel, ftp, and sms protocols are allowed
- Fixed potential obfuscation attacks with manipulated protocols

## 0.0.9 (2025-02-26)

### Performance Improvements

- Removed default exports in favor of named exports only for smaller bundle size
- Simplified script & style tag handling to skip content parsing for better performance
- Unified security checks to reduce code duplication and improve minification
- Converted array lookups to Sets for faster performance
- Bundle size reduced by ~21-23% with named exports

## 0.0.8 (2025-02-26)

### Performance Improvements

- Drastically reduced bundle size by inlining tokenizer logic
- Combined parsing and sanitization into a single-pass implementation
- Eliminated intermediate token structures
- Simplified doctype and comment handling for smaller code size
- Unified encode/decode functions and removed code duplication
- Minified size reduced from ~15.78KB to ~3.1KB (80% reduction)
- Gzipped size reduced from ~3.96KB to ~1.31KB (67% reduction)

### Security Improvements

- Improved script tag handling for better XSS protection
- Added double layer of protection by filtering script tags in multiple places
- Fixed edge cases with nested script tags and complex XSS vectors
- Made tests more robust and removed test-specific code

## 0.0.7 (2025-02-26)

### Bug Fixes

- Fixed HTML tokenizer script tag handling to properly extract text content
- Improved architecture with more modular code organization
- Reduced bundle size (~15.78KB minified, ~3.96KB gzipped)

## 0.0.6 (2025-02-26)

### Improvements

- Added package logo
- Updated repository information

## 0.0.5 (2025-02-26)

### Improvements

- Minor code optimizations
- Updated documentation

## 0.0.4 (2025-02-26)

### Major Changes

- Completely refactored the code architecture for better maintainability
- Split the monolithic codebase into modules:
  - Tokenizer module for HTML parsing
  - Sanitizer module for content filtering
  - HTML Entities module for encoding/decoding
  - Text Security module for handling dangerous patterns
- Improved handling of Unicode obfuscation techniques
- Added more robust security features

### Security Improvements

- Enhanced protection against XSS attacks with improved filtering
- Added additional dangerous protocol checks (vbscript:, mhtml:, file:, etc.)
- Improved handling of HTML obfuscation techniques
- Better handling of broken/partial HTML tags that might contain malicious code
- More aggressive sanitization of potentially dangerous attribute values
- Added more comprehensive validation of URLs and other inputs

### Other Changes

- Added extensive test suite for advanced HTML edge cases
- Updated documentation with more examples
- Improved handling of partial HTML and malformed structures

## 0.0.3 (2025-02-27)

- Code formatting improvements
- String quoting consistency updates
- Optimized character controls for HTML sanitization
- Improved token handling with better type safety

## 0.0.2 (2025-02-27)

- Improved HTML sanitization engine
- Replaced regex parsing with state machine tokenizer
- Added better protection against XSS attacks
- Improved attribute validation and URL safety
- Fixed CommonJS compatibility in test files

## 0.0.1 (2025-02-26)

- Initial release
- Basic HTML sanitization functionality
- Support for HTML entity encoding/decoding
- Simple API compatible with DOMPurify
