import { describe, expect, it } from "vitest";
import { createSanitizer, sanitize } from "./htmlSanitizer.js";

describe("createSanitizer", () => {
  it("reuses the default policy", () => {
    const compiled = createSanitizer();
    const input = '<div onclick="alert(1)"><strong>safe</strong></div>';

    expect(compiled(input)).toBe(sanitize(input));
  });

  it("normalizes and snapshots a custom policy", () => {
    const options = {
      allowedTags: ["DIV"],
      allowedAttributes: { DIV: ["CLASS"] },
    };
    const compiled = createSanitizer(options);

    options.allowedTags.length = 0;
    options.allowedAttributes.DIV.length = 0;

    expect(compiled('<DIV CLASS="safe" id="drop">ok</DIV>')).toBe(
      '<div class="safe">ok</div>',
    );
  });

  it("rejects unknown options in both public entry points", () => {
    const options = { allowedTag: ["p"], maxInputLength: 100 };
    expect(() => createSanitizer(options)).toThrow(
      'Unknown sanitizer option "allowedTag".',
    );
    expect(() => sanitize("<p>test</p>", options)).toThrow(
      'Unknown sanitizer option "allowedTag".',
    );
    const missingValue = { ...options, allowedTag: undefined };
    expect(() => createSanitizer(missingValue)).toThrow(TypeError);
  });

  it("replaces only the specified default lists", () => {
    const input = '<p class="note"><a href="/docs" title="Guide">Docs</a></p>';
    expect(sanitize(input, { allowedTags: ["a"] })).toBe(
      '<a href="/docs">Docs</a>',
    );
    expect(sanitize(input, { allowedAttributes: { a: ["title"] } })).toBe(
      '<p><a title="Guide">Docs</a></p>',
    );
  });

  it("rejects an invalid input limit when the policy is compiled", () => {
    expect(() => createSanitizer({ maxInputLength: -1 })).toThrow(
      "maxInputLength must be a non-negative safe integer or Infinity.",
    );
  });

  it("enforces the compiled input limit on every call", () => {
    const compiled = createSanitizer({ maxInputLength: 4 });

    expect(() => compiled("12345")).toThrow(
      "Input length 5 exceeds maxInputLength 4.",
    );
    expect(compiled("1234")).toBe("1234");
  });
});
