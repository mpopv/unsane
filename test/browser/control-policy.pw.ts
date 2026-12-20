import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import { sanitize } from "../../dist/index.js";

// Use upstream record numbers. Changes to Unsane's stored differences must
// never change which inputs the browsers check.
const records: Record<string, number[]> = {
  entities: [16, 28, 30, 31, 44, 46, 58, 60, 61, 74],
  numericEntities: Array.from({ length: 28 }, (_, i) => i + 11),
  unicodeChars: Array.from({ length: 28 }, (_, i) => i + 1),
  test3: [
    7, 73, 1303, 1304, 1307, 1310, 1314, 1317, 1351, 1354, 1436, 1437, 1440,
    1443,
  ],
};

type Token = ["Character", string] | ["StartTag", "a", { a: string }];
type Suite = { file: string; cases: [number, string, Token[]][] };
const policy = { allowedTags: ["a"], allowedAttributes: { a: ["a"] } };

test("checks all 80 control cases against the original browser DOM", async ({
  page,
}) => {
  const { suites }: { suites: Suite[] } = JSON.parse(
    readFileSync("test/corpus/html5lib-applicable.json", "utf8"),
  );
  const samples = suites.flatMap(({ file, cases }) =>
    cases
      .filter(([index]) => records[file]?.includes(index))
      .map(([index, input, tokens]) => ({
        id: `${file}:${index}`,
        input,
        tokens,
        output: sanitize(input, policy),
      })),
  );
  expect(new Set(samples.map(({ id }) => id)).size).toBe(80);

  const failures = await page.evaluate((cases) => {
    const failures: string[] = [];
    for (const { id, input, tokens, output } of cases) {
      const original = document.createElement("div");
      original.innerHTML = input;
      const sanitized = document.createElement("div");
      sanitized.innerHTML = output;

      // Build the reference directly from html5lib's token. Keep the literal
      // "<" before the vertical tab in test3:73. Drop the entire attribute
      // when its original value contains a control, including a raw NUL.
      const expected = document.createElement("div");
      const [token] = tokens;
      if (token[0] === "Character") {
        expected.textContent = token[1];
      } else {
        const link = document.createElement("a");
        link.setAttribute("a", token[2].a);
        expected.append(link);
      }
      if (tokens.length !== 1 || !original.isEqualNode(expected))
        failures.push(`${id} original`);

      if (token[0] === "Character") {
        expected.textContent = id === "test3:73" ? "<" : "";
      } else {
        expected.firstElementChild!.removeAttribute("a");
      }
      if (!sanitized.isEqualNode(expected)) failures.push(`${id} filtered`);
    }
    return failures;
  }, samples);
  expect(failures).toEqual([]);
});

test("drops raw NUL values and keeps replacement characters", async ({
  page,
}) => {
  const cases = ["\0", "\uFFFD", "&#0;"].map((value) => {
    const input = `<a a="x${value}y">link</a>`;
    return { input, output: sanitize(input, policy) };
  });
  const values = await page.evaluate((cases) => {
    function value(html: string) {
      const div = document.createElement("div");
      div.innerHTML = html;
      return div.querySelector("a")!.getAttribute("a");
    }
    return cases.map(({ input, output }) => [value(input), value(output)]);
  }, cases);
  const replaced = "x\uFFFDy";
  expect(values).toEqual([
    [replaced, null],
    [replaced, replaced],
    [replaced, replaced],
  ]);
});

test("drops plaintext and the remaining input", async ({ page }) => {
  const input = "<p>keep</p><plaintext>drop</plaintext><p>still text</p>";
  const output = sanitize(input);
  const plaintext = await page.evaluate((html) => {
    const div = document.createElement("div");
    div.innerHTML = html;
    return div.querySelector("plaintext")!.textContent;
  }, input);
  expect(plaintext).toBe("drop</plaintext><p>still text</p>");
  expect(output).toBe("<p>keep</p>");
});
