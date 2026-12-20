import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  decode,
  decodeAttributeValue,
  encode,
  escape,
  escapeDecoded,
  normalizeText,
} from "./htmlEntities.js";

describe("HTML entity helpers", () => {
  describe("encode", () => {
    it.each([
      ["<div>", {}, "&#x3C;div&#x3E;"],
      ["<div>", { useNamedReferences: true }, "&lt;div&gt;"],
      ["<div>", { decimal: true }, "&#60;div&#62;"],
      ["Hi", { encodeEverything: true }, "&#x48;&#x69;"],
      [
        "A<&",
        { encodeEverything: true, useNamedReferences: true },
        "&#x41;&lt;&amp;",
      ],
      ["😀\n", { encodeEverything: true }, "&#x1F600;&#xA;"],
      ["😀\r", { encodeEverything: true, decimal: true }, "&#128512;&#13;"],
      ["", {}, ""],
    ])("encodes %j with %j", (input, options, expected) => {
      expect(encode(input, options)).toBe(expected);
    });

    it("round-trips every code point through decode", () => {
      const text = "a\n\t😀𐐷é<&>\"'";

      expect(decode(encode(text, { encodeEverything: true }))).toBe(text);
      expect(
        decode(encode(text, { encodeEverything: true, decimal: true })),
      ).toBe(text);
    });
  });

  describe("escape", () => {
    it("escapes the complete context-safe character set", () => {
      expect(escape("&<>\"'`")).toBe("&amp;&lt;&gt;&quot;&#x27;&#x60;");
      expect(escape("Café and ordinary text")).toBe("Café and ordinary text");
      expect(escape("")).toBe("");
    });
  });

  describe("decode", () => {
    it.each([
      ["&lt;div&gt;&quot;&apos;&amp;", "<div>\"'&"],
      ["&LT;&GT;&QUOT;&AMP;", '<>"&'],
      ["&lt &amp &quot &nbsp", '< & " \u00A0'],
      ["&apos &unknown; &copy;", "&apos &unknown; ©"],
      ["caf&eacute; &Afr; &NotEqualTilde;", "café 𝔄 ≂\u0338"],
      ["&notin; &notit; &notin", "∉ ¬it; ¬in"],
      ["&amp;copy; &amp;#169;", "&copy; &#169;"],
      ["\r\n&#13;\r&#xD;", "\r\n\r\r\r"],
      ["&colon;&NewLine;&Tab;", ":\n\t"],
      ["&#60; &#38; &#34;", '< & "'],
      ["&#x3C; &#X3E;", "< >"],
      ["&#60 &#x3e", "< >"],
      ["&#0; &#128; &#x82; &#x9f;", "� € ‚ Ÿ"],
      ["&#xD800; &#xDFFF; &#x110000;", "� � �"],
      ["&#x10437;", "𐐷"],
      ["&#xFFFFFFFFFFFFFFFFFF;", "�"],
      ["&; &#; &#x; &#xG; &#-1;", "&; &#; &#x; &#xG; &#-1;"],
      ["", ""],
    ])("decodes %j", (input, expected) => {
      expect(decode(input)).toBe(expected);
    });

    it("leaves inherited object property names undecoded", () => {
      const input = "&constructor; &toString; &valueOf; &hasOwnProperty;";

      expect(decode(input)).toBe(input);
      expect(normalizeText(input)).toBe(escape(input));
      expect(decodeAttributeValue(input)).toBe(input);
    });

    it("decodes every WHATWG spelling in text and attributes", () => {
      const table: Record<string, { codepoints: number[] }> = JSON.parse(
        readFileSync(
          new URL(
            "../../test/corpus/whatwg-entities.json.txt",
            import.meta.url,
          ),
          "utf8",
        ),
      );
      const references = Object.keys(table);
      const expected = Object.values(table).map(({ codepoints }) =>
        String.fromCodePoint(...codepoints),
      );

      expect(references).toHaveLength(2231);
      expect(references.map(decode)).toEqual(expected);
      expect(references.map(decodeAttributeValue)).toEqual(expected);
      const legacy = references.filter((name) => !name.endsWith(";"));
      expect(legacy).toHaveLength(106);
      for (const suffix of ["=", "5", "X", "a"]) {
        const ambiguous = legacy.map((name) => name + suffix);
        expect(ambiguous.map(decodeAttributeValue)).toEqual(ambiguous);
        expect(ambiguous.map(decode)).toEqual(
          legacy.map(
            (name) => String.fromCodePoint(...table[name].codepoints) + suffix,
          ),
        );
      }
    });

    it("preserves the inclusive Unicode scalar boundaries", () => {
      expect(decode("&#xFFFF; &#x10FFFF;")).toBe(
        `${String.fromCodePoint(0xffff)} ${String.fromCodePoint(0x10ffff)}`,
      );
    });
  });

  describe("sanitizer normalization", () => {
    it("preserves browser-recognized named references without double decoding", () => {
      expect(normalizeText("&copy; &NotEqualTilde; &amp;copy;")).toBe(
        "© ≂\u0338 &amp;copy;",
      );
      expect(decodeAttributeValue("&copy; &amp;copy; &amp=literal")).toBe(
        "© &copy; &amp=literal",
      );
    });

    it("decodes numeric references before filtering controls and escaping", () => {
      expect(normalizeText("<&amp;&#128;&#0;&#9;&#127;`>")).toBe(
        "&lt;&amp;€�\t&#x60;&gt;",
      );
      expect(normalizeText("\u009f\u00a0")).toBe("\u00a0");
      expect(escapeDecoded(decodeAttributeValue("'\"<&madeup;"))).toBe(
        "&#x27;&quot;&lt;&amp;madeup;",
      );
    });

    it("escapes preserved references whose next character would change", () => {
      expect(normalizeText("&a\u0000mp;")).toBe("&amp;amp;");
      expect(normalizeText("&a\u0085mp;")).toBe("&amp;amp;");
      expect(normalizeText("&l&#116;")).toBe("&amp;lt");
      expect(normalizeText("&copy")).toBe("©");
      expect(normalizeText("&copy 2024 &copy\n&copy;&#65;")).toBe(
        "© 2024 ©\n©A",
      );
      expect(decodeAttributeValue("&copy")).toBe("©");
      expect(decodeAttributeValue("&l&#116;")).toBe("&lt");
      expect(decodeAttributeValue("&madeup;&#65;")).toBe("&madeup;A");

      for (const special of ['"', "'", "<", ">", "`"]) {
        const text = normalizeText(`&e${special}`);

        expect(text, special).toMatch(/^&amp;e&/);
        expect(normalizeText(text), special).toBe(text);
      }
    });

    it("keeps HTML whitespace while dropping other controls", () => {
      expect(normalizeText("a\tb\nc\fd\re\r\nf")).toBe("a\tb\nc\fd\ne\nf");
      expect(normalizeText("&#9;&#10;&#12;&#13;")).toBe("\t\n\f&#13;");
      expect(normalizeText("a\u0000\u0001\u0008\u000b\u000e\u001fb")).toBe(
        "ab",
      );
    });

    it("normalizes source line endings before reference decoding", () => {
      const source = "a\r\n&#13;\nb\r&#xD;";
      expect(normalizeText(source)).toBe("a\n&#13;\nb\n&#13;");
      expect(decodeAttributeValue(source)).toBe("a\n\r\nb\n\r");
      expect(escapeDecoded(decodeAttributeValue(source))).toBe(
        "a\n&#13;\nb\n&#13;",
      );
    });

    it("applies the attribute-context semicolon omission rule", () => {
      expect(decodeAttributeValue("&notit; &notin; &not! &not")).toBe(
        "&notit; ∉ ¬! ¬",
      );
      expect(decodeAttributeValue("&ampx &amp= &amp ")).toBe("&ampx &amp= & ");
    });
  });
});
