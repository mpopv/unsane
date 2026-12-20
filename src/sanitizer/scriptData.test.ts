import { describe, expect, it } from "vitest";
import { findScriptEnd } from "./scriptData.js";

describe("script data end tag", () => {
  it("starts at the specified offset and leaves end tag parsing to the caller", () => {
    const before = "</script><!--<script>";
    const input = before + "x</ScRiPt data-x='>'>tail";
    expect(findScriptEnd(input, before.length, "script")).toBe(
      before.length + 1,
    );
  });

  it.each([">", "/", " ", "\n", "\r", "\t", "\f"])(
    "recognizes a name followed by %j",
    (delimiter) => {
      expect(findScriptEnd(`</SCRIPT${delimiter}`, 0, "script")).toBe(0);
    },
  );

  it.each([
    "",
    "<",
    "</script",
    "</scriptx></script!></script\u00a0>",
    "<!--<script></script>",
    "<!--<script><!--</script>",
    "<!--<script></scrip></script>",
    "<!--<script>--\0></script>",
    "<!--<script>--!></script>",
    "<!-- --!><script></script>",
  ])("returns EOF when no tag ends the content in %j", (input) => {
    expect(findScriptEnd(input, 0, "script")).toBe(input.length);
  });

  it.each([
    "<script>",
    "<!-<script>",
    "<!-- ",
    "<!--><script>",
    "<!--x---><script>",
    "<!--<scriptx>",
    "<!--<script",
    "<!--<SCRIPT/>-</scRipt >",
    "<!--<script><script></script>",
    "<!--<script></script><script></script>",
    "<!--<script>--><script>",
  ])("finds the first appropriate end tag after %j", (prefix) => {
    expect(findScriptEnd(prefix + "</script>tail", 0, "script")).toBe(
      prefix.length,
    );
  });

  it("uses script for escape transitions even when the last start tag differs", () => {
    const prefix = "</script><!--<script></xmp></script>";
    expect(findScriptEnd(prefix + "</XMP>", 0, "xmp")).toBe(prefix.length);
  });
});
