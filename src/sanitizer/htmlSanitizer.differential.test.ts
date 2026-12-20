import { describe, it, expect } from "vitest";
import { sanitize } from "./htmlSanitizer.js";
import { DEFAULT_OPTIONS } from "./config.js";
import createDOMPurify from "dompurify";
import sanitizeHtml from "sanitize-html";
import { JSDOM } from "jsdom";

const { window } = new JSDOM("");
const DOMPurify = createDOMPurify(window);

const allowedTags = [...DEFAULT_OPTIONS.allowedTags];

const allowedAttributeMap = DEFAULT_OPTIONS.allowedAttributes;
const globalAttributes = [...(allowedAttributeMap["*"] ?? [])];

const domPurifyAllowedAttrs = Array.from(
  new Set(Object.values(allowedAttributeMap).flat()),
);

const forbidTags = [
  "script",
  "style",
  "iframe",
  "template",
  "svg",
  "math",
  "form",
  "object",
  "embed",
  "link",
  "meta",
];

const defaultAllowedSchemes = ["http", "https", "mailto", "tel", "ftp", "sms"];

function sanitizeWithDOMPurify(html: string): string {
  return DOMPurify.sanitize(html, {
    ALLOWED_TAGS: allowedTags,
    ALLOWED_ATTR: domPurifyAllowedAttrs,
    FORBID_TAGS: forbidTags,
    FORBID_ATTR: ["style"],
    ALLOW_DATA_ATTR: false,
  });
}

function sanitizeWithSanitizeHtml(html: string): string {
  const allowedAttributes = Object.fromEntries(
    Object.entries(allowedAttributeMap).map(([tag, attrs]) => [
      tag,
      [...attrs],
    ]),
  );
  allowedAttributes["*"] = globalAttributes;

  return sanitizeHtml(html, {
    allowedTags,
    allowedAttributes,
    allowedSchemes: defaultAllowedSchemes,
    allowedSchemesByTag: {
      a: defaultAllowedSchemes,
      img: ["http", "https", "ftp"],
    },
    allowProtocolRelative: false,
    enforceHtmlBoundary: true,
  });
}

function canonicalize(html: string): string {
  const dom = new JSDOM(`<body>${html}</body>`);
  return dom.window.document.body.innerHTML;
}

const benignCases = [
  {
    name: "simple paragraph",
    html: "<p>Hello world</p>",
  },
  {
    name: "nested strong text",
    html: "<p>Hello <strong>world</strong></p>",
  },
  {
    name: "link with safe attributes",
    html: '<a href="https://example.com" rel="noopener" target="_self" class="btn">Visit</a>',
  },
  {
    name: "whitespace around a link assignment",
    html: '<a href = "/docs" class = "btn">Visit</a>',
  },
  {
    name: "list with a query string and formatting",
    html: '<ul><li><strong>Now</strong></li><li><a href="/docs?q=1&amp;p=2">Read</a></li></ul>',
  },
  {
    name: "image with metadata",
    html: '<img src="https://example.com/x.png" alt="Example" width="100" height="50" class="img" />',
  },
  {
    name: "image with joining characters in the alternative text",
    html: '<img src = "/photo.png" alt = "👩‍💻 می‌روم">',
  },
  {
    name: "table structure",
    html: '<table class="layout"><tr><td id="cell">content</td></tr></table>',
    expected: '<table class="layout"><tr><td>content</td></tr></table>',
  },
  {
    name: "code block inside div",
    html: '<div id="note" class="alert"><code>const x = 1;</code></div>',
    expected: '<div class="alert"><code>const x = 1;</code></div>',
  },
  {
    name: "multiline Markdown output",
    html: "<p>first line\nsecond line</p>\n<ul>\n<li>one</li>\n<li>two</li>\n</ul>\n",
  },
  {
    name: "preformatted code with indentation",
    html: "<pre><code>if (ok) {\n\treturn 1;\n}\n</code></pre>",
  },
];

const executableOutputPatterns = [
  /<script\b/i,
  /<style\b/i,
  /<iframe\b/i,
  /<object\b/i,
  /<svg\b/i,
  /<math\b/i,
  /\son[a-z]+\s*=/i,
  /\sstyle\s*=/i,
  /\s(?:href|src|action|formaction|xlink:href)=["']?\s*(?:javascript|data|vbscript|file|blob|mhtml|filesystem):/i,
];

const hostileCases = [
  {
    name: "javascript anchor",
    html: '<a href="javascript:alert(1)" onclick="alert(1)">link</a>',
  },
  {
    name: "data URL anchor",
    html: '<a href="data:text/html,<script>alert(1)</script>">link</a>',
  },
  {
    name: "style URL payload",
    html: '<div style="background-image:url(javascript:alert(1))">payload</div>',
  },
  {
    name: "svg link payload",
    html: '<svg><a xlink:href="javascript:alert(1)">x</a></svg>',
  },
  {
    name: "math payload",
    html: '<math><mi xlink:href="data:x">x</mi></math>',
  },
  {
    name: "iframe payload",
    html: '<iframe srcdoc="<script>alert(1)</script>"></iframe><p>ok</p>',
  },
  {
    name: "malformed nested script",
    html: "<div><scr<script>ipt>alert(1)</script><span>ok</span></div>",
  },
];

function expectExecutableOutputInvariants(html: string): void {
  for (const pattern of executableOutputPatterns) {
    expect(html).not.toMatch(pattern);
  }
}

describe("htmlSanitizer benign differential parity", () => {
  for (const testCase of benignCases) {
    it(`preserves the expected DOM for ${testCase.name}`, () => {
      const expected = canonicalize(testCase.expected ?? testCase.html);
      expect(canonicalize(sanitize(testCase.html)), "Unsane").toBe(expected);
      expect(
        canonicalize(sanitizeWithDOMPurify(testCase.html)),
        "DOMPurify",
      ).toBe(expected);
      expect(
        canonicalize(sanitizeWithSanitizeHtml(testCase.html)),
        "sanitize-html",
      ).toBe(expected);
    });
  }
});

describe("htmlSanitizer hostile cross-sanitizer safety checks", () => {
  for (const testCase of hostileCases) {
    it(`keeps ${testCase.name} non-executable in every sanitizer`, () => {
      const results = [
        sanitize(testCase.html),
        sanitizeWithDOMPurify(testCase.html),
        sanitizeWithSanitizeHtml(testCase.html),
      ].map(canonicalize);

      for (const result of results) {
        expectExecutableOutputInvariants(result);
      }
    });
  }
});
