import { deepStrictEqual, strictEqual } from "node:assert";
import { compareSuite, expectations, suites } from "../test/corpus/html5lib.js";

const results = suites.map(compareSuite);
console.table(results.map(({ counts }) => counts));
deepStrictEqual(
  suites.map(({ file }) => file),
  Object.keys(expectations),
);
for (const result of results) {
  deepStrictEqual(result, expectations[result.counts.file]);
  strictEqual(result.counts.tokenDifferences, 0);
}

function hasControl(value: string): boolean {
  return /\p{Cc}/u.test(value.replace(/[\t\n\f\r]/g, ""));
}

const totals = { data: 0, compared: 0, matched: 0, text: 0, nul: 0, other: 0 };
for (const [position, { counts, differences }] of results.entries()) {
  totals.data += counts.data;
  totals.compared += counts.data - counts.excluded;
  totals.matched += counts.data - counts.excluded - counts.domDifferences;
  for (const [index, input, tokens] of suites[position].cases) {
    if (!(`dom-${index}` in differences)) continue;
    const [token] = tokens;
    if (
      tokens.length === 1 &&
      token[0] === "Character" &&
      hasControl(token[1])
    ) {
      totals.text++;
    } else if (
      tokens.length === 1 &&
      token[0] === "StartTag" &&
      hasControl(input)
    ) {
      if (input.includes("\0")) totals.nul++;
      else totals.other++;
    } else {
      throw new Error(`Unclassified DOM difference in ${counts.file}:${index}`);
    }
  }
}
console.log(`All ${totals.data} data-state token comparisons match.`);
console.log(
  `The sanitized DOM matches the unfiltered reference in ${totals.matched} of ${totals.compared} cases.`,
);
console.log(
  `The policy removes controls from text in ${totals.text} cases. It drops attributes with a raw NUL in ${totals.nul} cases and other controls in ${totals.other} cases.`,
);
