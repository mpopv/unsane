import { writeFile } from "node:fs/promises";
import { format } from "prettier";

const repository = "html5lib/html5lib-tests";
const commit = "224991ec10db04f056a89eed8b0bd8695fd2950e";
const destination = new URL("../test/corpus/", import.meta.url);
// All .test files in tokenizer/ at the pinned revision. Account for each record
// once, even when upstream also runs it in several non-default start states.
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

async function readFileCases(file) {
  const source = await download(`tokenizer/${file}.test`);
  const { tests, xmlViolationTests } = JSON.parse(source);
  if (file === "xmlViolation") {
    return { file, total: xmlViolationTests.length, cases: [] };
  }
  const cases = [];
  for (const [index, test] of tests.entries()) {
    if (test.initialStates && !test.initialStates.includes("Data state"))
      continue;
    // Retain the original one-based record number for diagnostics.
    const row = [index + 1, test.input, test.output];
    cases.push(
      test.doubleEscaped
        ? JSON.parse(JSON.stringify(row), (_, value) =>
            typeof value === "string" ? unescapeUnicode(value) : value,
          )
        : row,
    );
  }
  return { file, total: tests.length, cases };
}

const [license, suites] = await Promise.all([
  download("LICENSE"),
  Promise.all(files.map(readFileCases)),
]);
const corpus = { repository, commit, suites };
const json = await format(JSON.stringify(corpus), { parser: "json" });
await writeFile(new URL("html5lib-LICENSE.txt", destination), license);
await writeFile(new URL("html5lib-applicable.json", destination), json);
const count = suites.reduce((total, suite) => total + suite.cases.length, 0);
console.log(
  `Wrote ${count} html5lib data-state cases from ${suites.length} files.`,
);
