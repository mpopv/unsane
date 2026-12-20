import { describe, expect, it } from "vitest";
import { tokenize } from "./tokenizer.js";
import { sanitize } from "./htmlSanitizer.js";

function tokens(html: string) {
  const result: unknown[] = [];
  tokenize(html, {
    text: (text) => result.push(["text", text]),
    startTag: (name, attrs, selfClosing) =>
      result.push(["start", name, attrs, selfClosing]),
    endTag: (name) => result.push(["end", name]),
  });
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

  it("emits complete tokens before it applies a policy or decodes values", () => {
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
      ["text", "x&amp;y"],
      ["end", "section"],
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

  it("omits comments, skipped content and incomplete tags", () => {
    expect(
      tokens("a<!--b--><style>c</style><img alt/><p >d<span title='"),
    ).toEqual([
      ["text", "a"],
      ["start", "img", [["alt", "", false]], true],
      ["start", "p", [], false],
      ["text", "d"],
    ]);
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
