import { writeFile } from "node:fs/promises";
import { format } from "prettier";

const repository = "html5lib/html5lib-tests";
const commit = "224991ec10db04f056a89eed8b0bd8695fd2950e";
const destination = new URL("../test/corpus/", import.meta.url);
// All .test files in tokenizer/ at the pinned revision.
const files = [
  "contentModelFlags",
  "domjs",
  "entities",
  "escapeFlag",
  "namedEntities",
  "numericEntities",
  "pendingSpecChanges",
  "test1",
  "test2",
  "test3",
  "test4",
  "unicodeChars",
  "unicodeCharsProblematic",
  "xmlViolation",
];

async function download(path) {
  const url = `https://raw.githubusercontent.com/${repository}/${commit}/${path}`;
  const response = await fetch(url);
  if (!response.ok)
    throw new Error(`Unable to fetch ${url} (${response.status})`);
  return response.text();
}

// The tokenizer README specifies a second unescape pass in a few records.
function unescapeUnicode(value) {
  return value.replace(/\\u([0-9a-f]{4})/gi, (_, hex) =>
    String.fromCharCode(parseInt(hex, 16)),
  );
}

function makeRow(test, index) {
  // Retain the original one-based record number for diagnostics.
  const row = [index + 1, test.input, test.output];
  if (!test.doubleEscaped) return row;
  return JSON.parse(JSON.stringify(row), (_, value) =>
    typeof value === "string" ? unescapeUnicode(value) : value,
  );
}

async function readFileCases(file) {
  const source = await download(`tokenizer/${file}.test`);
  const { tests = [], xmlViolationTests = [] } = JSON.parse(source);
  const cases = [];
  const contexts = [];
  for (const [index, test] of tests.entries()) {
    const row = makeRow(test, index);
    const states = test.initialStates ?? ["Data state"];
    if (states.includes("Data state")) cases.push(row);

    // One record can apply to the data state and several other states.
    const otherStates = states.filter((state) => state !== "Data state");
    if (otherStates.length) {
      const context = [...row, otherStates];
      if (test.lastStartTag !== undefined) context.push(test.lastStartTag);
      contexts.push(context);
    }
  }
  const xml = xmlViolationTests.map(makeRow);
  return { file, total: tests.length + xml.length, cases, contexts, xml };
}

const [license, suites] = await Promise.all([
  download("LICENSE"),
  Promise.all(files.map(readFileCases)),
]);
const corpus = { repository, commit, suites };
const json = await format(JSON.stringify(corpus), { parser: "json" });
await writeFile(new URL("html5lib-LICENSE.txt", destination), license);
await writeFile(new URL("html5lib-applicable.json", destination), json);
const records = suites.reduce((sum, suite) => sum + suite.total, 0);
const data = suites.reduce((sum, suite) => sum + suite.cases.length, 0);
const contexts = suites.flatMap((suite) => suite.contexts);
const runs = contexts.reduce((sum, row) => sum + row[3].length, 0);
const xml = suites.reduce((sum, suite) => sum + suite.xml.length, 0);
console.log(
  `Wrote ${records} html5lib records from ${suites.length} files. ` +
    `${data} data-state cases, ${contexts.length} context records (${runs} runs), ${xml} XML cases.`,
);
