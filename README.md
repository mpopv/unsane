![Unsane logo](https://github.com/user-attachments/assets/ee83110e-82c1-4514-a8e9-da946096bab9)

# Unsane

Unsane filters HTML fragments with a TypeScript parser. It has no runtime
dependencies and does not require a browser DOM.

Use Unsane as an extra check for partially trusted HTML, such as output from
a Markdown filter. Read the [threat model](#threat-model) before you use it
with untrusted input.

## Features

- The tokenizer reads one HTML fragment from left to right.
- The parser checks quoted tag boundaries, script escapes and CDATA sections
  when it removes excluded elements.
- The tree builder applies the policy, closes open tags and writes the output.
  It does not keep a second copy of the tree.
- The decoder supports all HTML named and numeric character references.

See the [conformance matrix](https://github.com/mpopv/unsane/blob/main/test/corpus/html5lib-deviations.md)
for the supported HTML features, tests and known differences.

## Installation

```bash
npm install unsane
```

## Requirements

Use Node.js 22 or later for the CLI. The library uses ES modules. CI tests
the library in Node.js, Deno, Bun, Cloudflare workerd, Chromium, Firefox and
WebKit.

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

### Parser limits

The default input limit is 1,000,000 UTF-16 code units. Two additional
limits apply even if you set `maxInputLength` to `Infinity`.

- You can have up to 1,024 open elements. This count applies after policy
  filtering and repairs. Void elements such as `br` do not count. A
  self-closing non-void tag uses one level.
- A tag can have up to 256 attributes. The tokenizer counts duplicates and
  attributes that the policy removes. It skips the contents of excluded
  elements such as `script` without storing their attributes. If the policy
  adds a required `rel`, the result must also fit the limit.

If the input exceeds a limit, the sanitizer throws a `RangeError`. The CLI
writes an error to standard error and exits with status 1. It gives no
partial output. Allow space for the input and the output in memory. An
escaped string can be longer than its input.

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

A `<plaintext>` start tag makes the browser read all subsequent input as
text. Unsane removes the tag and everything that follows it. A literal
`</plaintext>` does not end this text.

For example, `<textarea title="> </textarea>">hidden</textarea>tail`
gives `tail`. The first `</textarea>` is part of the quoted attribute.

### Attribute values

Only the first occurrence of a repeated attribute counts. If Unsane rejects
that occurrence, it also removes all later occurrences. HTML whitespace can
occur on either side of `=`. Text attributes such as `alt` keep the Unicode
joining characters used in emoji and Persian text.

Unsane drops an attribute if its value contains a raw NUL (U+0000).
The HTML parser replaces that character with U+FFFD and records its source
for the sanitizer. A literal `�` and the reference `&#0;` both give U+FFFD
without this restriction. For example, `<img alt="a&#0;b">` keeps `alt="a�b"`.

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

// Decode HTML character references in text.
const decoded = decode("&lt;div&gt;&quot;text&quot;&lt;/div&gt;");
// -> '<div>"text"</div>'
decode("caf&eacute; &#233;");
// -> 'café é'

// Escape HTML special characters
const escaped = escape('<script>"alert"</script>');
// -> '&lt;script&gt;&quot;alert&quot;&lt;/script&gt;'
```

`decode()` reads one layer of character references in text. For example,
`decode("&amp;copy;")` returns the literal string `&copy;`. The
[HTML table](https://html.spec.whatwg.org/multipage/named-characters.html)
contains 2,125 names. You can omit the semicolon for 106 of them in some
contexts. Numeric references use the HTML replacement rules.

In an attribute, a name without a semicolon stays literal if an ASCII
letter, a digit or `=` follows it. For example, the value of
`alt="&copy=1"` stays `&copy=1`. The sanitizer writes that value as
`alt="&amp;copy=1"`. It checks each URL after it decodes the attribute.

The sanitizer converts a raw CR or CRLF to LF. It keeps a carriage return
from a numeric reference as `&#13;` so a browser can read it correctly.
It escapes literal ampersands and removes control characters from text
except HTML whitespace.

### CLI Usage

You can also sanitize input directly from the command line:

```bash
echo '<script>alert("xss")</script>' | npx unsane
```

This reads HTML from `stdin` and prints the sanitized result to `stdout`.

## Runtime Size

The size check reports the full library, a build with only `sanitize`, and
the generated character table alone. Both library builds include the table.
The limits apply to the full build and the npm package.

| Metric                       | Budget       |
| ---------------------------- | ------------ |
| Minified consumer ESM bundle | 48 KiB       |
| Minified + gzip              | 18 KiB       |
| Minified + Brotli            | 15 KiB       |
| npm tarball / unpacked size  | 36 / 112 KiB |
| Published file count         | 32 files     |

Use these commands to check size, memory use and throughput.

```bash
npm run analyze-size
npm run test:resources
npm run benchmark
npm run benchmark:compare
```

The [comparison](https://github.com/mpopv/unsane/blob/main/benchmarks/README.md)
measures throughput and peak process memory for Unsane, sanitize-html and
DOMPurify with jsdom. It checks the output of each library first.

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

The browser tests use a `div` to check that permitted fragments keep their
text, attributes and link destinations. For malformed markup, browsers can
give different results. For example, Chromium can read `&copy=1` in a link as
`©=1`. Unsane follows the [HTML attribute rule](https://html.spec.whatwg.org/multipage/parsing.html#named-character-reference-state)
and keeps the literal value in all three browsers.

## Contributing

Please see [CONTRIBUTING.md](CONTRIBUTING.md) for instructions on setting up the project and running tests. The `dist` directory is generated and should not be committed.

## License

MIT
