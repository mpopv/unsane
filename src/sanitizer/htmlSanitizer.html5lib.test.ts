import { describe, expect, it } from "vitest";
import { sanitize } from "./htmlSanitizer.js";
import {
  actualTokens,
  compareSuite,
  expectations,
  suites,
} from "../../test/corpus/html5lib.js";

describe("html5lib tokens and sanitized fragments", () => {
  it("accounts for each pinned tokenizer file and start state", () => {
    expect(suites.map(({ file }) => file)).toEqual(Object.keys(expectations));
    const states = suites.flatMap(({ contexts }) =>
      contexts.flatMap((row) => row[3]),
    );
    expect(states).toHaveLength(342);
    for (const [state, count] of Object.entries({
      "PLAINTEXT state": 52,
      "RCDATA state": 74,
      "RAWTEXT state": 71,
      "Script data state": 89,
      "CDATA section state": 56,
    }))
      expect(states.filter((value) => value === state)).toHaveLength(count);
  });

  for (const suite of suites) {
    it(`${suite.file}.test (${suite.total} records)`, () => {
      expect(compareSuite(suite)).toEqual(expectations[suite.file]);
    });
  }

  it("uses HTML rules for the four XML coercion inputs", () => {
    const rows = suites.flatMap(({ xml }) => xml);
    expect(rows.map(([, input]) => actualTokens(input))).toEqual([
      [["Character", "a\uFFFFb"]],
      [["Character", "a\fb"]],
      [],
      [["StartTag", "a", { b: "", c: "" }]],
    ]);
    expect(
      rows.map(([, input]) =>
        sanitize(input, { allowedAttributes: { a: ["b", "c"] } }),
      ),
    ).toEqual(["a\uFFFFb", "a\fb", "", '<a b="" c=""></a>']);
  });
});
