import { deepStrictEqual } from "node:assert";
import { compareSuite, expectations, suites } from "../test/corpus/html5lib.js";

const results = suites.map(compareSuite);
console.table(results.map(({ counts }) => counts));
deepStrictEqual(
  suites.map(({ file }) => file),
  Object.keys(expectations),
);
for (const result of results) {
  deepStrictEqual(result, expectations[result.counts.file]);
}

const totals = {
  data: 0,
  contexts: 0,
  xml: 0,
  matched: 0,
  tag: 0,
  attribute: 0,
  plaintext: 0,
  text: 0,
  nul: 0,
  other: 0,
};
for (const { counts, policy } of results) {
  totals.data += counts.data;
  totals.contexts += counts.contexts;
  totals.xml += counts.xml;
  totals.matched += counts.data - counts.domDifferences;
  for (const key of Object.keys(policy) as (keyof typeof policy)[])
    totals[key] += policy[key];
}
console.log(
  `All ${totals.data + totals.contexts} HTML token checks match. These include ${totals.data} data-state checks and ${totals.contexts} other start-state checks.`,
);
console.log(
  `The ${totals.xml} XML coercion records have separate HTML regression tests.`,
);
console.log(
  `The sanitized DOM matches the unfiltered reference in ${totals.matched} of ${totals.data} cases. All data-state records have DOM checks.`,
);
console.log(
  `The policy removes unsupported tag names in ${totals.tag} cases, unsupported attributes in ${totals.attribute} cases and plaintext in ${totals.plaintext} case.`,
);
console.log(
  `The policy removes controls from text in ${totals.text} cases. It drops attributes with a raw NUL in ${totals.nul} cases and other controls in ${totals.other} cases.`,
);
