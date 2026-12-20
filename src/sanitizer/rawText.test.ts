import { sanitize } from "./htmlSanitizer.js";
import { describe, expect, it } from "vitest";
import {
  findCommentEnd,
  findRawTextEnd,
  findTagEnd,
  shouldSkipElementContent,
} from "./rawText.js";

describe("raw-text scanning", () => {
  it("classifies only exact skipped-content element names", () => {
    const skipped =
      "base embed iframe link math meta noembed noframes noscript object plaintext script style svg template textarea title xmp".split(
        " ",
      );

    for (const tagName of skipped) {
      expect(shouldSkipElementContent(tagName), tagName).toBe(true);
      expect(shouldSkipElementContent(`${tagName}x`), `${tagName}x`).toBe(
        false,
      );
    }
    expect(shouldSkipElementContent("xscript")).toBe(false);
  });

  it.each([
    ["<!-->tail", 4],
    ["<!--->tail", 5],
    ["<!---->tail", 6],
    ["<!-- a -->tail", 9],
    ["<!-- a --!>tail", 10],
    ["<!-- a --!> b -->tail", 10],
    ["<!-- a --> b --!>tail", 9],
    ["<!--!> a -->tail", 11],
    ["<!---!> a -->tail", 12],
    ["<!-- unterminated", 16],
  ])("finds the browser comment end in %j", (html, end) => {
    expect(findCommentEnd(html, 1)).toBe(end);
  });

  it("starts the search at the current comment", () => {
    const html = "before<!-- first -->after<!-- second --!>tail";
    expect(findCommentEnd(html, html.lastIndexOf("<!--") + 1)).toBe(
      html.indexOf("tail") - 1,
    );
  });

  it("finds tag ends and uses EOF as the unterminated sentinel", () => {
    expect(findTagEnd("<script>text", 1)).toBe(7);
    expect(findTagEnd("<script", 1)).toBe(6);
  });

  it.each([">", "/>", " >", "\t>", "\n>", "\f>", "\r>"])(
    "accepts a raw-text close followed by %j",
    (suffix) => {
      const html = `<script>hidden</ScRiPt${suffix}<p>safe</p>`;
      expect(sanitize(html)).toBe("<p>safe</p>");
    },
  );

  it("rejects close-tag prefixes and keeps scanning for the exact name", () => {
    const html = "<style>hidden</stylex><p>still hidden</p></style><p>safe</p>";
    expect(findRawTextEnd(html, 7, "style")).toBe(html.indexOf("</style>"));
    expect(findRawTextEnd("</style>hidden", 1, "style")).toBe(14);
  });

  it.each(["\u00a0", "\v", "\u2003", ".", ":"])(
    "keeps %j inside the name of a closing tag",
    (character) => {
      const html = `<style>a</style${character}>b</StYlE>tail`;
      expect(sanitize(html)).toBe("tail");
    },
  );

  it("never ends plaintext content, even at a matching end tag", () => {
    expect(sanitize("<plaintext>a</plaintext><p>b</p>")).toBe("");
  });

  it("honors self-closing syntax only in foreign content", () => {
    expect(sanitize("<svg/>tail")).toBe("tail");
    expect(sanitize("<math />tail")).toBe("tail");
    expect(sanitize("<script/>tail")).toBe("");
    expect(sanitize("<svg a=b/>hidden</svg>tail")).toBe("tail");
  });

  it.each(["svg", "math"])("skips CDATA inside %s", (name) => {
    const end = `</${name}>`;
    expect(sanitize(`<${name}><x></x><![CDATA[${end}hidden]]>${end}tail`)).toBe(
      "tail",
    );
    expect(sanitize(`<${name}><![CDATA[${end}hidden`)).toBe("");
  });

  it.each(["svg", "math"])("recognizes CDATA only between %s tags", (name) => {
    for (const inner of [
      "<!-- <![CDATA[ -->",
      `<!-- </${name}> -->`,
      '<g data-id="<![CDATA["></g>',
      `<g data-id="</${name}>"></g>`,
      `<${name}><${name}/></${name}><text>label</text>`,
      `<${name}>inner</${name}>hidden`,
    ]) {
      expect(sanitize(`<${name}>${inner}</${name}>tail`)).toBe("tail");
    }
  });

  it("ignores end tags inside double-escaped script data", () => {
    expect(
      sanitize("<script><!--<script></script><p>hidden</p>--></script>tail"),
    ).toBe("tail");
    expect(sanitize("<script><!--<script></script>hidden")).toBe("");
  });

  it.each(["script", "textarea", "style", "svg"])(
    "reads quoted attributes on discarded %s tags",
    (name) => {
      const input = `<${name} a="> </${name}>" b = '>'>hidden</${name} c="> hidden">tail`;
      expect(sanitize(input)).toBe("tail");
      expect(sanitize(`<${name}${" a".repeat(300)}>hidden</${name}>tail`)).toBe(
        "tail",
      );
      expect(sanitize(`<${name} a='>hidden</${name}>tail`)).toBe("");
    },
  );
});
