import { describe, expect, it } from "vitest";
import { createSanitizer, sanitize } from "./htmlSanitizer.js";
import { ParserLimitError } from "./limits.js";

describe("parser resource limits", () => {
  const open = "<div>".repeat(1_024);
  const close = "</div>".repeat(1_024);
  const depthError = new ParserLimitError(
    "Too many open elements (limit 1024).",
  );
  const attrError = new ParserLimitError("Too many attributes (limit 256).");

  it("counts open elements after policy filtering and optional end tag repair", () => {
    expect(sanitize(`${open}<br><unknown>x`)).toBe(`${open}<br />x${close}`);
    expect(sanitize(`${open}</div><div>`)).toBe(`${open}</div><div>${close}`);
    expect(sanitize("<p>".repeat(1_025))).toBe("<p></p>".repeat(1_025));
  });

  it("rejects excess depth even when the input length has no limit", () => {
    const filter = createSanitizer({ maxInputLength: Infinity });
    expect(depthError).toBeInstanceOf(RangeError);
    expect(() => filter(open + "<span>")).toThrow(depthError);
    expect(() => filter(open + "<span/>")).toThrow(ParserLimitError);
    expect(filter("<p>ok")).toBe("<p>ok</p>");
  });

  it("counts each complete attribute before filtering or duplicate removal", () => {
    const attrs = " class".repeat(256);
    expect(sanitize(`<p${attrs}><p${attrs}>`)).toBe(
      "<p class></p><p class></p>",
    );
    for (const last of [" class", " class='x'", " class=y", " class="]) {
      expect(() => sanitize(`<p${attrs}${last}>`)).toThrow(attrError);
    }
    expect(() => sanitize(`<unknown${attrs} extra>`)).toThrow(ParserLimitError);
    expect(() => sanitize(`</p${attrs} extra>`)).toThrow(ParserLimitError);
  });

  it("reserves space for a required rel in the output", () => {
    const names = Array.from({ length: 255 }, (_, index) => `a${index}`);
    const filter = createSanitizer({
      allowedAttributes: { a: ["target", "rel", ...names] },
    });
    const input = (count: number) =>
      `<a target="_blank" ${names.slice(0, count).join(" ")}>`;
    const output = filter(input(254));
    expect(output).toContain(' rel="noopener noreferrer"');
    expect(filter(output)).toBe(output);
    expect(() => filter(input(255))).toThrow(attrError);
  });
});
