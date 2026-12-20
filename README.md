![Unsane logo](https://github.com/user-attachments/assets/ee83110e-82c1-4514-a8e9-da946096bab9)

# Unsane

Unsane filters HTML fragments with a TypeScript parser. It has no runtime
dependencies and does not require a browser DOM.

Use Unsane as an extra check for partially trusted HTML, such as output from
a Markdown filter. Read the [threat model](#threat-model) before you use it
with untrusted input.

## Features

- **Lightweight**: Runtime and published-package size budgets are enforced in CI
- **Zero dependencies**: Includes internal HTML entity encoder/decoder and state machine tokenizer
- **Run anywhere**: Doesn't rely on DOM APIs, JSDOM, or Node APIs, so you can use in any environment

## Installation

```bash
npm install unsane
```

## Requirements

Unsane requires a supported release of **Node.js 22 or later**.

## Usage

### Basic Usage

```javascript
// ES Modules
import { sanitize } from "unsane";

// Input: potentially malicious HTML
const dirty =
  '<script>alert("xss")</script><div onclick="alert(`pwned`)">Hello</div>';

// Output: clean HTML with dangerous elements/attributes removed
const clean = sanitize(dirty);
// -> '<div>Hello</div>'
```

### Configuration Options

You can customize the sanitizer behavior with options:

```javascript
import { sanitize } from "unsane";

const options = {
  // Custom list of allowed tags
  allowedTags: ["p", "span", "strong", "em", "a", "img"],

  // Custom list of allowed attributes for each tag
  allowedAttributes: {
    a: ["href", "target"],
    img: ["src", "alt", "width", "height"],
    "*": ["class"], // Attributes allowed on all elements
  },
};

const dirty =
  '<script>alert("xss")</script><a href="https://example.com" onclick="hack()" style="color:red">Link</a>';
const clean = sanitize(dirty, options);
// -> '<a href="https://example.com">Link</a>'
```

When the same policy is used repeatedly, compile it once to avoid rebuilding
its lookup tables for every input:

```javascript
import { createSanitizer } from "unsane";

const comments = createSanitizer({
  allowedTags: ["p", "strong", "em", "a"],
  allowedAttributes: { a: ["href"] },
});

comments('<p><a href="/docs">Read the docs</a></p>');
```

### Defaults

| Setting                        | Default                                                                                                                                                           |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Tags                           | `h1` through `h6`, `p`, `div`, `span`, `b`, `i`, `strong`, `em`, `a`, `img`, `ul`, `ol`, `li`, `table`, `tr`, `td`, `th`, `br`, `hr`, `code`, `pre`, `blockquote` |
| All tags                       | `class`                                                                                                                                                           |
| Additional attributes on `a`   | `href`, `target`, `rel`                                                                                                                                           |
| Additional attributes on `img` | `src`, `alt`, `width`, `height`                                                                                                                                   |
| Maximum input length           | 1,000,000 UTF-16 code units, as measured by JavaScript `string.length`                                                                                            |

Each option replaces its own default. If you omit an option, its default stays
in effect. Tag and attribute names ignore ASCII letter case.

- `allowedTags` replaces the complete tag list. An empty array removes all tags.
- `allowedAttributes` replaces the complete attribute map, including global
  attributes. Use the key `"*"` for attributes that apply to all permitted tags.
  Include a global list if you want to keep `class`.
- `maxInputLength` accepts a non-negative safe integer or `Infinity`. Use
  `Infinity` only for trusted input that already has a size limit.

```javascript
const html = '<p class="lead"><a href = "/docs" title="Guide">Read</a></p>';
sanitize(html, { allowedTags: ["a"] });
// '<a href="/docs">Read</a>'
sanitize(html, { allowedAttributes: { a: ["title"] } });
// '<p><a title="Guide">Read</a></p>'
```

### Configuration errors

Use plain objects for the options and the attribute map. Each list must be
an array of strings. Both `sanitize()` and `createSanitizer()` check the
configuration before they process HTML. An unknown option such as `allowedTag`,
an invalid name, or a prohibited entry causes a `TypeError`. An invalid
length limit causes a `RangeError`.

Tag names must start with an ASCII letter. The remaining characters can be
ASCII letters, digits, or underscores. Attribute names can contain ASCII
letters, digits, underscores, hyphens, and colons. Use explicit names such
as `data-note` and `aria-label`.

Unsane rejects the following entries in a policy. If they occur in the HTML
input, Unsane removes them.

- Document and form elements — `body`, `form`, `head`, `html`.
- Elements that Unsane removes with their content — `base`, `embed`, `iframe`,
  `link`, `math`, `meta`, `noembed`, `noframes`, `noscript`, `object`, `plaintext`,
  `script`, `style`, `svg`, `template`, `textarea`, `title`, `xmp`.
- Attribute names that start with `on`, `xlink:`, or `xmlns:`.
- The attributes `accesskey`, `attributionsrc`, `autofocus`, `commandfor`,
  `form`, `formaction`, `formenctype`, `formmethod`, `formnovalidate`,
  `formtarget`, `http-equiv`, `imagesrcset`, `is`, `nonce`, `ping`, `popover`,
  `popovertarget`, `popovertargetaction`, `slot`, `srcdoc`, `srcset`, `style`,
  `tabindex`, and `xmlns`.

### Attribute values

Only the first occurrence of a repeated attribute counts. If Unsane rejects
that occurrence, it also removes all later occurrences. HTML whitespace can
occur on either side of `=`. Text attributes such as `alt` keep the Unicode
joining characters used in emoji and Persian text.

Single-URL attributes, including legacy attributes such as `background`,
`dynsrc`, and `lowsrc`, all use the fixed protocol validator. Browsing-context
targets are limited to `_self` and `_blank`; `_blank` removes `opener` and adds
`noopener noreferrer`. Multi-URL and embedded-document grammars remain denied
instead of receiving incomplete parsing.

URL-bearing attributes use a fixed conservative protocol allowlist:
`http:`, `https:`, `mailto:`, `tel:`, `ftp:`, and `sms:`. Custom protocol
allowlists are intentionally not part of the public API. Relative URLs and
fragments are allowed, while protocol-relative URLs (`//example.com`, including
the `\\example.com` and `/\example.com` forms that browsers read the same way)
are removed.

Links with `target="_blank"` are emitted with `rel="noopener noreferrer"` even
when `rel` is omitted from a custom allowlist.

### Security Notes

- Unsane sanitizes HTML fragments, not full document policies. Keep Content
  Security Policy, Trusted Types, and framework escaping in place.
- URL attributes are checked after entity decoding and protocol normalization,
  but URL rewriting and link reputation checks remain the caller's job.
- Inputs longer than the configured `maxInputLength` throw a `RangeError`; keep
  upstream request-body limits in place for untrusted traffic.
- CSS is not sanitized. `style` attributes and `<style>` elements are dropped
  instead of parsed.
- SVG and MathML are outside the supported safe subset and are removed rather
  than partially sanitized.
- `id` is not allowed by default because named DOM properties can collide with
  application globals. If a custom policy enables `id` or `name`, namespace
  their values before inserting the result into a document.
- If you expand the tag or attribute allowlists, add app-specific tests for the
  markup you now accept.

### HTML Entity Functions

```javascript
import { encode, decode, escape } from "unsane";

// Encode special characters into entities
const encoded = encode('<div>"text"</div>');
// -> '&#x3C;div&#x3E;&#x22;text&#x22;&#x3C;/div&#x3E;'

// Decode numeric references and Unsane's compact named-reference set
const decoded = decode("&lt;div&gt;&quot;text&quot;&lt;/div&gt;");
// -> '<div>"text"</div>'
decode("caf&eacute; &#233;");
// -> 'caf&eacute; é' (named references outside the compact set are kept)

// Escape HTML special characters
const escaped = escape('<script>"alert"</script>');
// -> '&lt;script&gt;&quot;alert&quot;&lt;/script&gt;'
```

`decode()` is not a full HTML entity decoder. It decodes every numeric
reference but only these named references: `&amp;`, `&lt;`, `&gt;`, `&quot;`
(plus their uppercase forms), `&apos;`, `&nbsp;`, `&colon;`, `&NewLine;`, and
`&Tab;`. Other named references, such as `&eacute;` or `&copy;`, are returned
unchanged; use a full decoder if you need the complete HTML table.

Numeric references follow the HTML replacement rules for nulls, surrogates,
out-of-range values, and the Windows-1252 compatibility range. During
sanitization, named references outside Unsane's compact built-in decoder are
preserved for the browser to interpret, so their visible value is not changed
and the runtime does not need to ship the full multi-thousand-entry entity
table. URL attributes keep such references only when the scheme and
protocol-relative checks are already settled before the first one, so the
browser's decoding cannot change the verdict; otherwise the reference is
escaped and stays literal text.

### CLI Usage

You can also sanitize input directly from the command line:

```bash
echo '<script>alert("xss")</script>' | npx unsane
```

This reads HTML from `stdin` and prints the sanitized result to `stdout`.

## Runtime Size

The size check measures two builds. One includes all exports. The other
includes only `sanitize`. The limits apply to the full build and the npm
package. They leave space for parser corrections.

| Metric                       | Budget       |
| ---------------------------- | ------------ |
| Minified consumer ESM bundle | 10 KiB       |
| Minified + gzip              | 5 KiB        |
| Minified + Brotli            | 4.5 KiB      |
| npm tarball / unpacked size  | 20 / 100 KiB |
| Published file count         | 32 files     |

You can check the package size yourself with:

```bash
npm run analyze-size
```

This command enforces conservative bundle and published-package budgets in CI
so accidental growth fails before release. Runtime throughput can be measured
against representative plain-text, safe-fragment, attribute-heavy, raw-content,
and hostile-nesting workloads with:

```bash
npm run benchmark
```

## Threat Model

- **Supported contexts**: Designed for server-side rendering pipelines and JavaScript runtimes (Node.js ≥22, Cloudflare Workers, Deno) where DOM APIs are unavailable. Browser usage is possible, but the sanitizer never mutates DOM nodes directly; it only returns sanitized HTML strings.
- **Supported inputs**: Operates on HTML _fragments_ (snippets for HTML containers). Full documents (`<!DOCTYPE>`, `<html>`, `<head>`) are normalized but not guaranteed to preserve structure.
- **Guarantees**: Removes elements outside a conservative allowlist, strips disallowed attributes (especially event handlers, protocol-relative URLs, and URL-bearing attributes with non-HTTP(S)/mailto/tel/ftp/sms protocols), normalizes and escapes inline text, and self-closes void tags.
- **Non-goals / exclusions**: Does **not** sanitize or interpret CSS (`style` attributes are dropped), JavaScript, MathML, or SVG namespaces—content in those namespaces is removed rather than partially sanitized. It does not attempt to sanitize inline `<style>` blocks or external resources (`<link>`, `<script>`, `<iframe>`, etc.) and should be paired with CSPs.
- **Consumer responsibilities**: Validate that customized `allowedTags`/`allowedAttributes` meet your application’s needs, run application-specific allowlist tests, and apply additional sanitization for CSS/URL rewriting if end users can supply styles or alternate protocols.
- **Intended use**: Defense-in-depth for semi-trusted markup (e.g., Markdown already filtered elsewhere). Do not treat Unsane as a drop-in replacement for battle-tested libraries like DOMPurify without additional auditing, fuzzing, and monitoring.

## Security Features

Unsane is designed to protect against common XSS vectors:

- Removes dangerous tags like `<script>`, `<style>`, `<iframe>`, etc.
- Strips event handler attributes (`onclick`, `onerror`, etc.)
- Removes `javascript:` URLs and other dangerous protocols
- Handles unicode escape sequences in URLs
- Properly encodes HTML entities
- Closes open tags and repairs common nesting errors
- Uses a state machine to read tags, text, and attributes
- Robust handling of attribute values with proper quote parsing

## Browser Compatibility

Works in all modern browsers as well as Node.js environments. No DOM or browser APIs are required.

## Contributing

Please see [CONTRIBUTING.md](CONTRIBUTING.md) for instructions on setting up the project and running tests. The `dist` directory is generated and should not be committed.

## License

MIT
