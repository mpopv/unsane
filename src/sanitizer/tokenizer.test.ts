import { describe, expect, it } from "vitest";
import { tokenize, type TextState } from "./tokenizer.js";
import { sanitize } from "./htmlSanitizer.js";

function tokens(html: string, state?: TextState, name?: string) {
  const result: unknown[] = [];
  tokenize(
    html,
    {
      text: (text) => result.push(["text", text]),
      startTag: (name, attrs, selfClosing) =>
        result.push(["start", name, attrs, selfClosing]),
      endTag: (name) => result.push(["end", name]),
    },
    state,
    name,
  );
  return result;
}

describe("fragment tokenizer", () => {
  it.each([
    "title.card",
    "style:note",
    "script\u00a0note",
    "TITLE=NOTE",
    "textarea!",
  ])("keeps content after the complete unsupported name %j", (name) => {
    expect(sanitize(`<${name}>one</${name}><p>two</p>`)).toBe("one<p>two</p>");
  });

  it("converts only uppercase ASCII letters in tag and attribute names", () => {
    expect(tokens("<MARK DATA-K></MARK>")).toEqual([
      ["start", "marK", [["data-K", "", false]], false],
      ["end", "marK"],
    ]);
    expect(
      sanitize("<marK>one</marK><mark data-K>two</mark>", {
        allowedTags: ["mark"],
        allowedAttributes: { mark: ["data-k"] },
      }),
    ).toBe("one<mark>two</mark>");
  });

  it("decodes text and leaves attribute references for the policy", () => {
    expect(
      tokens(
        'hi<SECTION  OnClick="x" a b = "&amp;" B=c d=><b/>x&amp;y</SECTION>',
      ),
    ).toEqual([
      ["text", "hi"],
      [
        "start",
        "section",
        [
          ["onclick", "x", true],
          ["a", "", false],
          ["b", "&amp;", true],
          ["b", "c", true],
          ["d", "", true],
        ],
        false,
      ],
      ["start", "b", [], true],
      ["text", "x&y"],
      ["end", "section"],
    ]);
  });

  it("decodes only RCDATA and data, then resumes parsing tags", () => {
    const input = "a\r\n&amp;\0</XmP x='>'>&lt;<b>";
    for (const state of [
      "RCDATA state",
      "RAWTEXT state",
      "Script data state",
    ] as const) {
      expect(tokens(input, state, "xmp")).toEqual([
        ["text", state === "RCDATA state" ? "a\n&�" : "a\n&amp;�"],
        ["end", "xmp"],
        ["text", "<"],
        ["start", "b", [], false],
      ]);
      expect(tokens("</xmp>", state)).toEqual([["text", "</xmp>"]]);
    }
  });

  it("keeps literal content in PLAINTEXT and CDATA", () => {
    expect(
      tokens("&lt;\0</plaintext>", "PLAINTEXT state", "plaintext"),
    ).toEqual([["text", "&lt;�</plaintext>"]]);
    expect(tokens("&lt;\0]]>&lt;", "CDATA section state")).toEqual([
      ["text", "&lt;\0"],
      ["text", "<"],
    ]);
    expect(tokens("]]><a>", "CDATA section state")).toEqual([
      ["start", "a", [], false],
    ]);
  });

  it("keeps the first equals sign as the name when it starts an attribute", () => {
    expect(tokens("<z => <z ==> <z ===>")).toEqual([
      ["start", "z", [["=", "", false]], false],
      ["text", " "],
      ["start", "z", [["=", "", true]], false],
      ["text", " "],
      ["start", "z", [["=", "=", true]], false],
    ]);
  });

  it("replaces NULs in names while keeping the source length", () => {
    expect(tokens("<A\0B a\0=1 \0\0></A\0B>after")).toEqual([
      [
        "start",
        "a�b",
        [
          ["a�", "1", true],
          ["��", "", false],
        ],
        false,
      ],
      ["end", "a�b"],
      ["text", "after"],
    ]);
    expect(sanitize("<d\0iv>one</d\0iv><p cl\0ass=x>two")).toBe(
      "one<p>two</p>",
    );
  });

  it.each(["", "'", '"'])(
    "replaces NULs inside %j attribute values",
    (quote) => {
      expect(tokens(`<a a=${quote}a\0b\0${quote} b=� c=&#0;>`)).toEqual([
        [
          "start",
          "a",
          [
            ["a", "a�b�", true, true],
            ["b", "�", true],
            ["c", "&#0;", true],
          ],
          false,
        ],
      ]);
    },
  );

  it("leaves data-state NULs for the text policy", () => {
    expect(tokens("a\0b")).toEqual([["text", "a\0b"]]);
    expect(sanitize("<p>a\0b")).toBe("<p>ab</p>");
  });

  it("reads plaintext as a data-state start tag before the sanitizer discards it", () => {
    expect(tokens("<PLAINTEXT>foobar")).toEqual([
      ["start", "plaintext", [], false],
      ["text", "foobar"],
    ]);
    expect(sanitize("one<PLAINTEXT>foobar</plaintext><b>tail")).toBe("one");
  });

  it("omits comments and incomplete tags, and leaves element removal to the handler", () => {
    const input = "a<!--b--><style>c</style><img alt/><p >d<span title='";
    expect(tokens(input)).toEqual([
      ["text", "a"],
      ["start", "style", [], false],
      ["text", "c"],
      ["end", "style"],
      ["start", "img", [["alt", "", false]], true],
      ["start", "p", [], false],
      ["text", "d"],
    ]);
    expect(sanitize(input)).toBe("a<img alt /><p>d</p>");
  });

  it("keeps a literal end tag opener at the end of the input", () => {
    expect(tokens("</")).toEqual([["text", "</"]]);
    expect(sanitize("one</")).toBe("one&lt;/");
    expect(sanitize("<b>two</")).toBe("<b>two&lt;/</b>");
    expect(sanitize("three</b")).toBe("three");
  });

  it("ignores empty and invalid end tags up to the next greater-than sign", () => {
    expect(tokens("a</></1></  b>b</?>")).toEqual([
      ["text", "a"],
      ["text", "b"],
    ]);
    expect(sanitize("a</1 ' >b")).toBe("ab");
    expect(sanitize("a</1")).toBe("a");
  });
});
