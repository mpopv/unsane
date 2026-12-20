import { describe, expect, it } from "vitest";
import { DEFAULT_MAX_INPUT_LENGTH } from "./config.js";
import {
  assertValidInput,
  compilePolicy,
  serializeAttributes,
} from "./policy.js";
import type { ParsedAttribute } from "./tokenizer.js";
import type { SanitizerOptions } from "../types.js";

describe("sanitizer policy", () => {
  describe("compilePolicy", () => {
    it("compiles the default fail-closed policy once", () => {
      const first = compilePolicy();
      const second = compilePolicy();

      expect(first).toBe(second);
      expect(first.allowedTags).toContain("p");
      expect(first.allowedAttributes.get("*")).toEqual(new Set(["class"]));
      expect(first.maxInputLength).toBe(DEFAULT_MAX_INPUT_LENGTH);
    });

    it("normalizes, merges, and snapshots a custom policy", () => {
      const options = {
        allowedTags: ["DIV", "div"],
        allowedAttributes: {
          DIV: ["CLASS"],
          div: ["DATA-ID"],
        },
        maxInputLength: 42,
      };
      const policy = compilePolicy(options);

      options.allowedTags.length = 0;
      options.allowedAttributes.DIV.length = 0;

      expect(policy.allowedTags).toEqual(new Set(["div"]));
      expect(policy.allowedAttributes.get("div")).toEqual(
        new Set(["class", "data-id"]),
      );
      expect(policy.maxInputLength).toBe(42);
    });

    it.each([
      [null, "Invalid options."],
      [[], "Invalid options."],
      [new Date(), "Invalid options."],
      [{ allowedTags: null }, "Invalid allowedTags."],
      [{ allowedTags: ["div", 1] }, "Invalid allowedTags."],
      [{ allowedTags: ["marK"] }, 'Invalid allowedTags entry "marK".'],
      [
        { allowedAttributes: { marK: [] } },
        'Invalid allowedAttributes key "marK".',
      ],
      [
        { allowedAttributes: { div: ["data-K"] } },
        'Invalid allowedAttributes.div entry "data-K".',
      ],
      [{ allowedAttributes: null }, "Invalid allowedAttributes."],
      [{ allowedAttributes: [] }, "Invalid allowedAttributes."],
      [{ allowedAttributes: new Map() }, "Invalid allowedAttributes."],
      [
        { allowedAttributes: { "bad tag": [] } },
        'Invalid allowedAttributes key "bad tag".',
      ],
      [
        { allowedAttributes: { div: [""] } },
        'Invalid allowedAttributes.div entry "".',
      ],
      [
        { allowedAttributes: { "*": ["*"] } },
        'Invalid allowedAttributes.* entry "*".',
      ],
      [
        { maxInputLength: 1.2 },
        "maxInputLength must be a non-negative safe integer or Infinity.",
      ],
      [
        { maxInputLength: Number.MAX_SAFE_INTEGER + 1 },
        "maxInputLength must be a non-negative safe integer or Infinity.",
      ],
      [
        { allowedAttributes: { div: "class" } },
        "Invalid allowedAttributes.div.",
      ],
      [
        { maxInputLength: null },
        "maxInputLength must be a non-negative safe integer or Infinity.",
      ],
      [
        { maxInputLength: -1 },
        "maxInputLength must be a non-negative safe integer or Infinity.",
      ],
      [
        { maxInputLength: Number.NaN },
        "maxInputLength must be a non-negative safe integer or Infinity.",
      ],
    ])("rejects malformed runtime options %#", (options, message) => {
      expect(() =>
        compilePolicy(options as unknown as SanitizerOptions),
      ).toThrow(message);
    });

    it("accepts zero and infinite input limits", () => {
      expect(compilePolicy({ maxInputLength: 0 }).maxInputLength).toBe(0);
      expect(compilePolicy({ maxInputLength: Infinity }).maxInputLength).toBe(
        Infinity,
      );
    });
  });

  describe("assertValidInput", () => {
    it("accepts bounded input and an explicit infinite limit", () => {
      expect(() => assertValidInput("1234", 4)).not.toThrow();
      expect(() => assertValidInput("12345", Infinity)).not.toThrow();
    });

    it.each([
      [null, 1, "Invalid html."],
      ["12345", 4, "Input length 5 exceeds maxInputLength 4."],
    ])("rejects invalid input bounds %#", (html, limit, message) => {
      expect(() => assertValidInput(html, limit as number)).toThrow(message);
    });
  });

  describe("element capabilities", () => {
    it("accepts inert names and records without a prototype", () => {
      const attrs = Object.assign(Object.create(null), {
        Widget: ["aria-label"],
      });
      const policy = compilePolicy({
        allowedTags: ["Widget", "formx"],
        allowedAttributes: attrs,
      });
      expect([...policy.allowedTags]).toEqual(["widget", "formx"]);
      expect(policy.allowedAttributes.get("widget")).toEqual(
        new Set(["aria-label"]),
      );
    });

    it.each([
      "",
      "a b",
      "x-widget",
      "1p",
      "html",
      "head",
      "body",
      "form",
      "base",
      "meta",
      "link",
      "SCRIPT",
      "plaintext",
      "embed",
      "svg",
      "math",
    ])("rejects unsupported element %j", (name) => {
      expect(() => compilePolicy({ allowedTags: [name] })).toThrow(
        `Invalid allowedTags entry "${name}".`,
      );
    });
  });

  describe("attribute capabilities", () => {
    const unsupportedAttributes =
      "accesskey attributionsrc autofocus commandfor form formaction formenctype formmethod formnovalidate formtarget http-equiv imagesrcset is nonce ping popover popovertarget popovertargetaction slot srcdoc srcset style tabindex xmlns".split(
        " ",
      );
    const allowedAttributes = [
      "class",
      "data-note",
      "href",
      "id",
      "rel",
      "target",
      "title",
      "stylex",
      "xlinker",
      "xmlnsx",
    ];
    const policy = compilePolicy({
      allowedTags: ["a", "div"],
      allowedAttributes: {
        a: allowedAttributes,
        "*": ["class"],
      },
    });

    function serialize(attributes: ParsedAttribute[], tagName = "a"): string {
      return serializeAttributes(attributes, tagName, policy);
    }

    it("drops later duplicates even when the first occurrence is rejected", () => {
      expect(
        serialize([
          ["href", "javascript:alert(1)", true],
          ["href", "/safe", true],
          ["title", "bad\u0000value", true],
          ["title", "safe", true],
          ["target", "named", true],
          ["target", "_blank", true],
        ]),
      ).toBe("");
    });

    it("keeps allowlisted inert values and the first duplicate", () => {
      expect(
        serialize([
          ["title", "one &amp; two", true],
          ["title", "drop", true],
          ["class", "notice", true],
          ["id", "scoped", true],
          ["data-note", "", false],
          ["unknown", "drop", true],
        ]),
      ).toBe(' title="one &amp; two" class="notice" id="scoped" data-note');
    });

    it("rejects every unsupported attribute family while preserving near misses", () => {
      for (const name of [
        ...unsupportedAttributes,
        "onclick",
        "ONCLICK",
        "xlink:href",
        "xmlns:xlink",
        "bad name",
        "bad=",
      ]) {
        expect(() =>
          compilePolicy({ allowedAttributes: { "*": [name] } }),
        ).toThrow(`Invalid allowedAttributes.* entry "${name}".`);
      }
      const attributes: ParsedAttribute[] = [
        ...unsupportedAttributes.map((name): ParsedAttribute => [
          name,
          "active",
          true,
        ]),
        ["onclick", "active", true],
        ["xlink:href", "/active", true],
        ["xmlns:xlink", "/active", true],
        ["stylex", "safe", true],
        ["xlinker", "safe", true],
        ["xmlnsx", "safe", true],
      ];

      expect(serialize(attributes)).toBe(
        ' stylex="safe" xlinker="safe" xmlnsx="safe"',
      );
    });

    it("validates URL-bearing attributes after entity decoding", () => {
      expect(
        serialize([
          ["href", "https://example.com/?a=1&amp;b=2", true],
          ["href", "javascript:alert(1)", true],
        ]),
      ).toBe(' href="https://example.com/?a=1&amp;b=2"');
      expect(serialize([["href", "javascript&#58;alert(1)", true]])).toBe("");
      expect(serialize([["href", "/\\example.com", true]])).toBe("");
    });

    it("checks URL values after one HTML decoding pass", () => {
      expect(serialize([["href", "/a?x=1&sol;b&amp;c", true]])).toBe(
        ' href="/a?x=1/b&amp;c"',
      );
      expect(serialize([["href", "/a?x=&amp;copy;", true]])).toBe(
        ' href="/a?x=&amp;copy;"',
      );
      for (const url of [
        "/&sol;example.com",
        "/&bsol;example.com",
        "&fjlig;avascript:alert(1)",
        "java&period;script:alert(1)",
        "javascript&amp;colon;alert(1)",
      ]) {
        expect(serialize([["href", url, true]]), url).toBe("");
      }
    });

    it("keeps ambiguous names literal in attribute values", () => {
      expect(
        serialize([["title", "caf&eacute; &copy=1 &notit; &notin;", true]]),
      ).toBe(' title="café &amp;copy=1 &amp;notit; ∉"');
    });

    it("drops controls from inert attributes instead of keyword filtering", () => {
      expect(
        serialize([
          ["title", "javascript:alert(1)", true],
          ["data-note", "bad\u0000value", true],
        ]),
      ).toBe(' title="javascript:alert(1)"');
    });

    it("preserves Unicode joining characters and HTML whitespace in text attributes", () => {
      for (const text of ["👩‍💻", "می‌روم", "line\nbreak", "a\tb"]) {
        expect(serialize([["title", text, true]])).toBe(` title="${text}"`);
      }
      expect(serialize([["title", "👩&#8205;💻", true]])).toBe(' title="👩‍💻"');
      expect(serialize([["href", "/a\u200db", true]])).toBe("");
    });

    it("constrains targets and hardens blank links", () => {
      expect(
        serialize([
          ["href", "/docs", true],
          ["target", " _BLANK ", true],
          ["rel", "opener NOFOLLOW noopener", true],
        ]),
      ).toBe(
        ' href="/docs" target="_blank" rel="nofollow noopener noreferrer"',
      );
      expect(serialize([["target", "_blank", true]])).toBe(
        ' target="_blank" rel="noopener noreferrer"',
      );
      expect(
        serialize([
          ["target", "_blank", true],
          ["rel", "", false],
        ]),
      ).toBe(' target="_blank" rel="noopener noreferrer"');
      expect(serialize([["target", " _SELF ", true]])).toBe(' target="_self"');
      expect(serialize([["target", "named", true]])).toBe("");
      expect(serialize([["target", "", false]])).toBe(" target");
    });

    it("does not attach link relations to non-anchor targets", () => {
      const anyTarget = compilePolicy({
        allowedTags: ["div"],
        allowedAttributes: { "*": ["target"] },
      });

      expect(
        serializeAttributes([["target", "_blank", true]], "div", anyTarget),
      ).toBe(' target="_blank"');
    });

    it("escapes literal ampersands in original and rewritten rel values", () => {
      expect(serialize([["rel", "help &madeup;", true]])).toBe(
        ' rel="help &amp;madeup;"',
      );
      expect(
        serialize([
          ["target", "_blank", true],
          ["rel", "help &madeup;", true],
        ]),
      ).toBe(' target="_blank" rel="help &amp;madeup; noopener noreferrer"');
    });
  });
});
