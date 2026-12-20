import { describe, expect, it } from "vitest";
import {
  compareSuite,
  expectations,
  suites,
} from "../../test/corpus/html5lib.js";

describe("html5lib data-state tokens and sanitized fragments", () => {
  it("accounts for each pinned tokenizer file", () => {
    expect(suites.map(({ file }) => file)).toEqual(Object.keys(expectations));
  });

  for (const suite of suites) {
    it(`${suite.file}.test (${suite.cases.length} data-state cases)`, () => {
      const actual = compareSuite(suite);
      expect(actual).toEqual(expectations[suite.file]);
      expect(actual.counts.tokenDifferences).toBe(0);
    });
  }
});
