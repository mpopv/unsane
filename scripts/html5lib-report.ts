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
console.log("All differences match the reviewed html5lib expectations.");
