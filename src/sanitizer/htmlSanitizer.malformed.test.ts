import { describe, expect, it } from "vitest";
import { JSDOM } from "jsdom";
import { sanitize } from "./htmlSanitizer.js";

function browserBody(html: string): string {
  return new JSDOM(`<body>${html}</body>`).window.document.body.innerHTML;
}

type BrowserNode = InstanceType<JSDOM["window"]["Node"]>;

// Describes elements and text; comments are skipped because Unsane drops them.
function browserTree(html: string): string {
  const body = new JSDOM(`<body>${html}</body>`).window.document.body;
  return JSON.stringify(
    (function describe(node: BrowserNode): unknown[] {
      return Array.from(node.childNodes)
        .filter((child) => child.nodeType !== child.COMMENT_NODE)
        .map((child) =>
          child.nodeType === child.TEXT_NODE
            ? ["#text", child.textContent]
            : [child.nodeName.toLowerCase(), describe(child)],
        );
    })(body),
  );
}

describe("htmlSanitizer malformed parser corpus", () => {
  it("strips comments without leaking markup inside them", () => {
    expect(sanitize("a<!-- <img src=x onerror=alert(1)> -->b")).toBe("ab");
    expect(sanitize("a<!-- unterminated")).toBe("a");
  });

  it("ends comments and bogus comments where browsers do", () => {
    for (const input of [
      "<!--><b>after empty comment</b>",
      "<!---><b>after empty comment</b>",
      "<!----><b>after empty comment</b>",
      "<!-- x --!><b>after bang-closed comment</b>",
      "<!-- x --!><b>bang first</b>-->tail",
      "<!-- x --><b>dash first</b> --!> tail",
      "<!--!><b>still a comment</b>-->after",
      "<!---!><b>still a comment</b>-->after",
      "<?xml version='1.0'?><p>after processing instruction</p>",
      "<![CDATA[x]]><p>after CDATA</p>",
      "<!DOCTYPE html><p>after doctype</p>",
    ]) {
      const output = sanitize(input);

      expect(output, input).not.toMatch(/<!|<\?|&lt;[!?]/);
      expect(browserTree(output), input).toBe(browserTree(input));
    }
  });

  it("treats a slash inside a start tag as an attribute separator", () => {
    const options = {
      allowedTags: ["a", "b", "img"],
      allowedAttributes: { a: ["href", "title"], img: ["src"] },
    };

    expect(sanitize('<a/href="https://example.com/">link</a>', options)).toBe(
      '<a href="https://example.com/">link</a>',
    );
    expect(sanitize('<a href="/x"/title="t">link</a>', options)).toBe(
      '<a href="/x" title="t">link</a>',
    );
    expect(sanitize('<img src="x.png"/onerror="alert(1)">', options)).toBe(
      '<img src="x.png" />',
    );
    expect(sanitize("<b/ >text</b>", options)).toBe("<b>text</b>");
    expect(browserTree("<b/ >text</b>")).toBe(browserTree("<b>text</b>"));
  });

  it("keeps a stray '<' as text and reconsumes the next character", () => {
    for (const [input, expected] of [
      ["<<<b>x</b>", "&lt;&lt;<b>x</b>"],
      ["a < b <<b>c</b>", "a &lt; b &lt;<b>c</b>"],
      ["trailing <", "trailing &lt;"],
      ["<", "&lt;"],
    ]) {
      const output = sanitize(input);

      expect(output, input).toBe(expected);
      expect(browserTree(output), input).toBe(browserTree(input));
    }
  });

  it("drops dangerous raw-content containers with their contents", () => {
    expect(sanitize("<style>alert(1)</style><p>ok</p>")).toBe("<p>ok</p>");
    expect(sanitize("<iframe><p>bad</p></iframe><p>ok</p>")).toBe("<p>ok</p>");
    expect(
      sanitize("<template><img src=x onerror=alert(1)></template>ok"),
    ).toBe("ok");
  });

  it("recognizes raw-content end tags only at HTML name boundaries", () => {
    expect(
      sanitize("<script>bad</scriptx><p>still bad</p></ScRiPt ><p>safe</p>"),
    ).toBe("<p>safe</p>");
    expect(
      sanitize("<style>bad</stylesheet><p>still bad</p></style/><p>safe</p>"),
    ).toBe("<p>safe</p>");
    expect(
      sanitize("<textarea>bad</textarea!><p>still bad</p></textarea>safe"),
    ).toBe("safe");
  });

  it("does not treat self-closing syntax as closing HTML raw-text elements", () => {
    expect(sanitize("<textarea/><p>not exposed</p>")).toBe("");
    expect(sanitize("<script/><p>not exposed</p>")).toBe("");
  });

  it("drops SVG and MathML containers rather than partially sanitizing namespaces", () => {
    expect(
      sanitize('<svg><a href="https://example.com">link</a></svg><p>ok</p>'),
    ).toBe("<p>ok</p>");
    expect(sanitize("<math><mi>x</mi></math><p>ok</p>")).toBe("<p>ok</p>");
    expect(sanitize("<svg /><p>ok</p>")).toBe("<p>ok</p>");
  });

  it("keeps only the first occurrence of each attribute like browsers", () => {
    expect(
      sanitize('<div class="one" class="two" id="x">Text</div>', {
        allowedTags: ["div"],
        allowedAttributes: { div: ["class", "id"] },
      }),
    ).toBe('<div class="one" id="x">Text</div>');

    const input = '<a href="javascript:alert(1)" href="/safe">Link</a>';
    const output = sanitize(input, {
      allowedTags: ["a"],
      allowedAttributes: { a: ["href"] },
    });

    expect(output).toBe("<a>Link</a>");
    expect(browserBody(input)).toBe('<a href="javascript:alert(1)">Link</a>');
  });

  it("rejects raw NUL in the first attribute without rejecting U+FFFD", () => {
    const input =
      '<a href="/x\0y" href="/ok" class="\0" class="fine">a</a>' +
      '<img alt="raw\0null" alt="later" src="/a\0b">' +
      '<img alt="literal � and &#0;" src="/�">';
    const output = sanitize(input);
    expect(output).toBe(
      '<a>a</a><img /><img alt="literal � and �" src="/�" />',
    );
    expect(sanitize(output)).toBe(output);
  });

  it("drops plaintext and everything after it", () => {
    expect(sanitize("<p>a</p><plaintext><b>b</b></plaintext><p>c</p>")).toBe(
      "<p>a</p>",
    );

    const document = new JSDOM("<plaintext><b>b</b>").window.document;
    expect(document.querySelector("b")).toBeNull();
    expect(document.querySelector("plaintext")?.textContent).toBe("<b>b</b>");
  });

  it("does not split tags, names, or unquoted values at non-breaking spaces", () => {
    expect(sanitize('<div\u00a0class="x">Text</div>')).toBe("Text");
    expect(sanitize('<div class\u00a0="x">Text</div>')).toBe("<div>Text</div>");
    expect(sanitize("<img alt=\u00a0Lake\u00a0Tahoe>")).toBe(
      '<img alt="\u00a0Lake\u00a0Tahoe" />',
    );
  });

  it("handles repeated slashes between attributes", () => {
    expect(sanitize("<p>one<br/ / / >two</p>")).toBe("<p>one<br />two</p>");
    expect(sanitize("<b>one</b/>two")).toBe("<b>one</b>two");
  });

  it("drops unterminated quoted attributes instead of repairing them unsafely", () => {
    expect(sanitize('<div title="unterminated>Text</div>')).toBe("");
  });

  it("keeps hostile output inert after browser reparsing", () => {
    const hostileInputs = [
      "a<!-- <img src=x onerror=alert(1)> -->b",
      '<svg><a href="javascript:alert(1)">link</a></svg><p>ok</p>',
      "<div><table><tr><td><img src=x onerror=alert(1)></td></tr></table></div>",
      '<a href="java\nscript:alert(1)" target="_blank">link</a>',
      "<math><mtext></form><form><mglyph><style></math><img src=x onerror=alert(1)>",
    ];

    for (const input of hostileInputs) {
      const reparsed = browserBody(sanitize(input));

      expect(reparsed).not.toMatch(/<script\b/i);
      expect(reparsed).not.toMatch(/<svg\b/i);
      expect(reparsed).not.toMatch(/<math\b/i);
      expect(reparsed).not.toMatch(/\son[a-z]+\s*=/i);
      expect(reparsed).not.toMatch(/\s(?:href|src)=["']?\s*javascript:/i);
    }
  });

  it("does not let self-closing syntax keep non-void elements open in browsers", () => {
    const input = '<a href="https://example.com"/>Trusted account settings';
    const sanitized = sanitize(input);

    expect(sanitized).toBe(
      '<a href="https://example.com"></a>Trusted account settings',
    );
    expect(browserBody(sanitized)).toBe(sanitized);

    const document = new JSDOM(`<body>${sanitized}</body>`).window.document;
    expect(document.querySelector("a")?.textContent).toBe("");
    expect(document.body.textContent).toBe("Trusted account settings");
  });

  it("preserves browser-visible named and numeric reference semantics", () => {
    const input =
      '<p title="&copy; &NotEqualTilde; &amp;copy; &#128; &#0;">' +
      "&copy &NotEqualTilde; &amp;copy; &#128; &#0;</p>";
    const output = sanitize(input, {
      allowedTags: ["p"],
      allowedAttributes: { p: ["title"] },
    });
    const inputDocument = new JSDOM(`<body>${input}</body>`).window.document;
    const outputDocument = new JSDOM(`<body>${output}</body>`).window.document;

    expect(output).toBe(
      '<p title="© ≂\u0338 &amp;copy; € �">' + "© ≂\u0338 &amp;copy; € �</p>",
    );
    expect(outputDocument.body.textContent).toBe(
      inputDocument.body.textContent,
    );
    expect(outputDocument.querySelector("p")?.title).toBe(
      inputDocument.querySelector("p")?.title,
    );
    expect(
      sanitize(output, {
        allowedTags: ["p"],
        allowedAttributes: { p: ["title"] },
      }),
    ).toBe(output);
  });

  it("keeps URL references and protocol-relative checks aligned with browsers", () => {
    const options = { allowedTags: ["a"], allowedAttributes: { a: ["href"] } };
    const resolvedHref = (html: string) =>
      new JSDOM(`<body>${html}</body>`, {
        url: "https://app.test/page",
      }).window.document.querySelector("a")?.href;

    const preserved = '<a href="/docs?x=1&sol;2&amp;y=&copy;">x</a>';
    expect(sanitize(preserved, options)).toBe(
      '<a href="/docs?x=1/2&amp;y=©">x</a>',
    );
    expect(resolvedHref(sanitize(preserved, options))).toBe(
      resolvedHref(preserved),
    );

    for (const href of ["\\\\evil.test", "/\\evil.test", "\\/evil.test"]) {
      expect(new URL(href, "https://app.test/").host).toBe("evil.test");
      expect(sanitize(`<a href="${href}">x</a>`, options)).toBe("<a>x</a>");
    }

    const ambiguous = sanitize('<a href="/&sol;evil.test">x</a>', options);
    expect(ambiguous).toBe("<a>x</a>");
  });

  it("does not let removed markup or controls merge text into a new reference", () => {
    const options = { allowedTags: ["p"], allowedAttributes: { p: ["title"] } };

    for (const input of [
      "&l<x>t;",
      "&l<!-- -->t;",
      "&l&#116;",
      "<p title='&l&#116;'>&nb<x></x>sp;</p>",
    ]) {
      const output = sanitize(input, options);
      const inputDocument = new JSDOM(`<body>${input}</body>`).window.document;
      const outputDocument = new JSDOM(`<body>${output}</body>`).window
        .document;

      expect(sanitize(output, options), input).toBe(output);
      expect(outputDocument.body.textContent, input).toBe(
        inputDocument.body.textContent,
      );
      expect(outputDocument.querySelector("p")?.title, input).toBe(
        inputDocument.querySelector("p")?.title,
      );
    }

    const withControl = sanitize("&a\u0000mp;");
    expect(withControl).toBe("&amp;amp;");
    expect(sanitize(withControl)).toBe(withControl);
  });

  it("keeps literal and referenced carriage returns distinct in the DOM", () => {
    const value = "a\r\nb&#13;\nc\r&#xD;";
    const input = '<p class="' + value + '">' + value + "</p>";
    const output = sanitize(input);
    const paragraph = JSDOM.fragment(output).querySelector("p")!;
    expect(paragraph.className).toBe("a\nb\r\nc\n\r");
    expect(paragraph.textContent).toBe("a\nb\r\nc\n\r");
    expect(sanitize(output)).toBe(output);
  });

  it("preserves whitespace that browsers keep in text", () => {
    for (const input of [
      "first line\nsecond line",
      "<p>hello\nworld</p>",
      "<b>a</b>\n<b>b</b>",
      "<ul>\n\t<li>one</li>\r\n</ul>",
      "<pre><code>line1\n\tline2\f\n</code>\n</pre>",
    ]) {
      const output = sanitize(input);

      expect(output, input).toBe(input.replace(/\r\n?/g, "\n"));
      expect(browserTree(output), input).toBe(browserTree(input));
    }

    expect(sanitize("<p>a\u0000b\u0001c\u000bd</p>")).toBe("<p>abcd</p>");
  });

  it("repairs optional paragraph and heading end tags like browsers", () => {
    const input =
      "<p>intro<h2>heading<h3>next</h3>tail<p>second<div>block</div>after";
    const output = sanitize(input);

    expect(output).toBe(
      "<p>intro</p><h2>heading</h2><h3>next</h3>tail<p>second</p><div>block</div>after",
    );
    expect(browserTree(output)).toBe(browserTree(input));
  });

  it("repairs list items without closing items in an outer list scope", () => {
    const input = "<ul><li>one<li>two<ul><li>inner<li>next</ul><li>three</ul>";
    const output = sanitize(input);

    expect(output).toBe(
      "<ul><li>one</li><li>two<ul><li>inner</li><li>next</li></ul></li><li>three</li></ul>",
    );
    expect(browserTree(output)).toBe(browserTree(input));
  });

  it("repairs rows and cells into a browser-stable table tree", () => {
    const input = "<table><tr><td>a<td>b<tr><th>c<td>d</table>";
    const output = sanitize(input);

    expect(output).toBe(
      "<table><tr><td>a</td><td>b</td></tr><tr><th>c</th><td>d</td></tr></table>",
    );
    expect(browserTree(output)).toBe(browserTree(input));
  });

  it("repairs definition lists and table sections for custom safe policies", () => {
    const input =
      "<dl><dt>term<dd>definition<dt>next</dl>" +
      "<table><thead><tr><th>h<tbody><tr><td>b<tfoot><tr><td>f</table>";
    const options = {
      allowedTags: [
        "dl",
        "dt",
        "dd",
        "table",
        "thead",
        "tbody",
        "tfoot",
        "tr",
        "th",
        "td",
      ],
      allowedAttributes: {},
    };
    const output = sanitize(input, options);

    expect(browserTree(output)).toBe(browserTree(input));
  });
});

// Browsers repair most tree differences again when they parse the output, so
// these cases pin the exact serialization as well as browser equivalence.
describe("htmlSanitizer tree repair and tokenizer contracts", () => {
  function policy(allowedTags: string[], allowedAttributes = {}) {
    return { allowedTags, allowedAttributes };
  }

  it.each([
    [
      "<h1>a<h2>b<h3>c<h4>d<h5>e<h6>f<h1>g",
      policy(["h1", "h2", "h3", "h4", "h5", "h6"]),
      "<h1>a</h1><h2>b</h2><h3>c</h3><h4>d</h4><h5>e</h5><h6>f</h6><h1>g</h1>",
    ],
    [
      "<ol><li>a<ol><li>b<li>c</ol><li>d</ol>",
      policy(["ol", "li"]),
      "<ol><li>a<ol><li>b</li><li>c</li></ol></li><li>d</li></ol>",
    ],
    [
      "<menu><li>a<menu><li>b</menu><li>c</menu>",
      policy(["menu", "li"]),
      "<menu><li>a<menu><li>b</li></menu></li><li>c</li></menu>",
    ],
    [
      "<dl><dt>a<dd>b<dt>c<dd>d<dl><dt>e<dd>f</dl>g</dl>",
      policy(["dl", "dt", "dd"]),
      "<dl><dt>a</dt><dd>b</dd><dt>c</dt><dd>d<dl><dt>e</dt><dd>f</dd></dl>g</dd></dl>",
    ],
    [
      "<table><thead><tr><th>h<tbody><tr><td>b<tfoot><tr><td>f<tbody><tr><td>g</table>",
      policy(["table", "thead", "tbody", "tfoot", "tr", "td", "th"]),
      "<table><thead><tr><th>h</th></tr></thead><tbody><tr><td>b</td></tr></tbody><tfoot><tr><td>f</td></tr></tfoot><tbody><tr><td>g</td></tr></tbody></table>",
    ],
    [
      "<table><tbody><tr><td><table><tbody><tr><td>x</table>y</table>",
      policy(["table", "tbody", "tr", "td"]),
      "<table><tbody><tr><td><table><tbody><tr><td>x</td></tr></tbody></table>y</td></tr></tbody></table>",
    ],
    [
      "<table><tr><td>a<table><tr><td>b</table>c<th>d<td><b>e</b></table>",
      policy(["table", "tr", "td", "th", "b"]),
      "<table><tr><td>a<table><tr><td>b</td></tr></table>c</td><th>d</th><td><b>e</b></td></tr></table>",
    ],
    [
      "<table><tr><td>a<thead><tr><td>b<tfoot><tr><td>c<tbody><tr><td>d</table>",
      policy(["table", "thead", "tbody", "tfoot", "tr", "td"]),
      "<table><tr><td>a<thead><tr><td>b</td></tr></thead><tfoot><tr><td>c</td></tr></tfoot><tbody><tr><td>d</td></tr></tbody></td></tr></table>",
    ],
    [
      "<table><thead><tr><th>h<theadx>x</theadx><xthead>y</xthead></table>",
      policy(["table", "thead", "tr", "th", "theadx", "xthead"]),
      "<table><thead><tr><th>h<theadx>x</theadx><xthead>y</xthead></th></tr></thead></table>",
    ],
    [
      "<p>a<sup>1</sup><picture>b</picture>c</p>",
      policy(["p", "sup", "picture"]),
      "<p>a<sup>1</sup><picture>b</picture>c</p>",
    ],
    [
      "<h1>a<h2x>b</h2x><xh2>c</xh2>d</h1>",
      policy(["h1", "h2x", "xh2"]),
      "<h1>a<h2x>b</h2x><xh2>c</xh2>d</h1>",
    ],
    [
      "<div><div></div></div>after",
      policy(["div"]),
      "<div><div></div></div>after",
    ],
  ])("repairs %j exactly like a browser", (input, options, expected) => {
    const output = sanitize(input, options);

    expect(output).toBe(expected);
    expect(browserTree(output)).toBe(browserTree(input));
  });

  it.each([
    ['<b"x>text</b>', "text"],
    ['<a class href="/x">l</a>', '<a class href="/x">l</a>'],
    ['<a class/href="/x">l</a>', '<a class href="/x">l</a>'],
    ["<a class/>x", "<a class></a>x"],
    ["<b title.>text</b>", "<b>text</b>"],
    ['<a href= "/x">l</a>', '<a href="/x">l</a>'],
    ["<a href=>l</a>", '<a href="">l</a>'],
    ['<a class=x href="/y">l</a>', '<a class="x" href="/y">l</a>'],
  ])("tokenizes the attributes in %j", (input, expected) => {
    expect(sanitize(input)).toBe(expected);
  });

  it.each([" ", "\t", "\n", "\f", "\r", " \r\n\t "])(
    "keeps attribute values with HTML whitespace %j around '='",
    (space) => {
      for (const quote of ['"', "'", ""]) {
        const input = `<a${space}class${space}href${space}=${space}${quote}/docs${quote}>Read</a>`;
        const output = sanitize(input);
        expect(output).toBe('<a class href="/docs">Read</a>');
        expect(browserBody(output)).toBe(browserBody(input));
      }
    },
  );

  it("keeps adjacent attributes with and without values", () => {
    expect(sanitize('<img src = "/photo.jpg" alt = "Lake" class  />')).toBe(
      '<img src="/photo.jpg" alt="Lake" class />',
    );
    expect(sanitize('<a class  href = "" rel  >Docs</a>')).toBe(
      '<a class href="" rel>Docs</a>',
    );
    expect(sanitize('<a href = "/first" href="/second">Docs</a>')).toBe(
      '<a href="/first">Docs</a>',
    );
    expect(sanitize('<a href = "/docs" style = "color:red">Docs</a>')).toBe(
      '<a href="/docs">Docs</a>',
    );
  });

  it("drops embed without removing its sibling", () => {
    expect(sanitize('<embed src="/x"><p>ok</p>')).toBe("<p>ok</p>");
  });
});
