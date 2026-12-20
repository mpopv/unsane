import { describe, it, expect } from "vitest";
import {
  ALLOWED_PROTOCOLS,
  checkUrlAttributeValue,
  isUrlAttribute,
} from "./securityUtils.js";

describe("Security Utils", () => {
  describe("isUrlAttribute", () => {
    it("should identify URL-bearing attributes", () => {
      for (const attribute of [
        "archive",
        "background",
        "cite",
        "classid",
        "codebase",
        "data",
        "dynsrc",
        "href",
        "itemid",
        "longdesc",
        "lowsrc",
        "manifest",
        "poster",
        "profile",
        "SRC",
        "usemap",
      ]) {
        expect(isUrlAttribute(attribute)).toBe(true);
      }
      expect(isUrlAttribute("xlink:href")).toBe(false);
      expect(isUrlAttribute("data-test")).toBe(false);
    });
  });

  describe("checkUrlAttributeValue", () => {
    it("should allow empty values, relative URLs, fragments, and allowed protocols", () => {
      expect(checkUrlAttributeValue("")).toBe(true);
      expect(checkUrlAttributeValue("/docs?q=alert(1)")).toBe(true);
      expect(checkUrlAttributeValue("./docs")).toBe(true);
      expect(checkUrlAttributeValue("../docs")).toBe(true);
      expect(checkUrlAttributeValue("#section")).toBe(true);

      for (const protocol of ALLOWED_PROTOCOLS) {
        expect(checkUrlAttributeValue(`${protocol}//example.com`)).toBe(true);
      }
    });

    it("should reject protocol-relative URLs and disallowed protocols", () => {
      expect(checkUrlAttributeValue("//example.com/path")).toBe(false);
      expect(checkUrlAttributeValue("&#47&#47example.com/path")).toBe(false);
      expect(checkUrlAttributeValue("\\\\example.com/path")).toBe(false);
      expect(checkUrlAttributeValue("/\\example.com/path")).toBe(false);
      expect(checkUrlAttributeValue("\\/example.com/path")).toBe(false);
      expect(checkUrlAttributeValue("&#92;&#92;example.com/path")).toBe(false);
      expect(checkUrlAttributeValue("/a\\b")).toBe(true);
      expect(checkUrlAttributeValue("\\a")).toBe(true);
      expect(checkUrlAttributeValue("javascript:void(0)")).toBe(false);
      expect(checkUrlAttributeValue("data:text/plain,hello")).toBe(false);
      expect(checkUrlAttributeValue("vbscript:msgbox(1)")).toBe(false);
      expect(checkUrlAttributeValue("unknown:thing")).toBe(false);
      expect(checkUrlAttributeValue("/docs/custom:thing")).toBe(true);
    });

    it("should decode entity-obfuscated protocols before checking", () => {
      expect(checkUrlAttributeValue("j&#97;vascript:void(0)")).toBe(false);
      expect(checkUrlAttributeValue("&#104;ttps://example.com")).toBe(true);
      expect(checkUrlAttributeValue("javascript&#58;void(0)")).toBe(false);
      expect(checkUrlAttributeValue("jav&#x09;ascript:void(0)")).toBe(false);
      expect(checkUrlAttributeValue("java&tab;script:void(0)")).toBe(false);
      expect(checkUrlAttributeValue("java&nbsp;script:void(0)")).toBe(false);
      expect(checkUrlAttributeValue("https://example.com/a&nbsp;b")).toBe(true);
      expect(checkUrlAttributeValue("https://example.com/a&tab;b")).toBe(false);
      expect(checkUrlAttributeValue("&#106;avascript:void(0)")).toBe(false);
      expect(checkUrlAttributeValue("&#106avascript:void(0)")).toBe(false);
      expect(
        checkUrlAttributeValue(
          "&#x6A&#x61&#x76&#x61&#x73&#x63&#x72&#x69&#x70&#x74&#x3A;void(0)",
        ),
      ).toBe(false);
      expect(checkUrlAttributeValue("javascript&colon;void(0)")).toBe(false);
      expect(
        checkUrlAttributeValue(`javascript&${"amp;".repeat(7)}colon;void(0)`),
      ).toBe(false);
    });

    it("should leave inherited object property names inert", () => {
      for (const inheritedName of ["constructor", "toString", "valueOf"]) {
        const value = `&${inheritedName};:relative`;

        expect(() => checkUrlAttributeValue(value)).not.toThrow();
        expect(checkUrlAttributeValue(value)).toBe(true);
      }
    });

    it("should keep recursive entity decoding within its fixed bound", () => {
      let encodedColon = "&colon;";

      for (let layer = 0; layer < 8; layer++) {
        encodedColon = `&amp;${encodedColon.slice(1)}`;
      }

      expect(checkUrlAttributeValue(`javascript${encodedColon}alert(1)`)).toBe(
        true,
      );

      expect(
        checkUrlAttributeValue(
          `javascript&amp;${encodedColon.slice(1)}alert(1)`,
        ),
      ).toBe(true);
    });

    it("should reject control and unicode obfuscation characters", () => {
      expect(checkUrlAttributeValue("java\tscript:void(0)")).toBe(false);
      expect(checkUrlAttributeValue("java script:void(0)")).toBe(false);
      expect(checkUrlAttributeValue("h t t p s ://example.com")).toBe(true);
      expect(checkUrlAttributeValue("javascript\u200C:void(0)")).toBe(false);
      expect(checkUrlAttributeValue("https://example.com/\u0001x")).toBe(false);
      expect(checkUrlAttributeValue("https://example.com/\u007Fx")).toBe(false);
      expect(checkUrlAttributeValue("https://example.com/\u009Fx")).toBe(false);
      expect(checkUrlAttributeValue("https://example.com/\u200Cx")).toBe(false);
      expect(checkUrlAttributeValue("https://example.com/\u200Dx")).toBe(false);
      expect(checkUrlAttributeValue("https://example.com/\u200Fx")).toBe(false);
      expect(checkUrlAttributeValue("https://example.com/\uFEFFx")).toBe(false);
      expect(checkUrlAttributeValue("https://example.com/&#127;x")).toBe(false);
      expect(checkUrlAttributeValue("https://example.com/&#159;x")).toBe(false);
    });

    it("leaves unknown names in decoded URLs as literal text", () => {
      for (const value of [
        "#&madeup;",
        "ab/&madeup;",
        "ab&madeup;:x",
        "a.b+c-1&madeup;",
      ]) {
        expect(checkUrlAttributeValue(value)).toBe(true);
      }
    });

    it("should leave unknown or invalid entities inert", () => {
      expect(checkUrlAttributeValue("https://example.com/&madeup;/x")).toBe(
        true,
      );
      expect(checkUrlAttributeValue("https://example.com/&#999999999;/x")).toBe(
        true,
      );
      expect(checkUrlAttributeValue("https://example.com/&#999999999/x")).toBe(
        true,
      );
      expect(checkUrlAttributeValue("https://example.com/&#xD800;/x")).toBe(
        true,
      );
    });
  });
});
