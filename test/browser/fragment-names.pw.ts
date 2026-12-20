import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import { sanitize } from "../../dist/index.js";

type Token =
  | ["StartTag", string, Record<string, string>, true?]
  | ["Character" | "EndTag" | "Comment" | "DOCTYPE", ...unknown[]];
type Suite = { file: string; cases: [number, string, Token[]][] };

// These are the permitted names that occur in this group of records.
const policy = {
  allowedTags: ["a", "foo", "h", "z"],
  allowedAttributes: { "*": ["a", "0"] },
};

test("checks 116 fragments with unsupported names or plaintext", async ({
  page,
}) => {
  const { suites }: { suites: Suite[] } = JSON.parse(
    readFileSync("test/corpus/html5lib-applicable.json", "utf8"),
  );
  const counts = { tag: 0, attribute: 0, plaintext: 0, withValidAttribute: 0 };
  const samples = [];
  for (const { file, cases } of suites) {
    for (const [index, input, tokens] of cases) {
      const first = tokens[0];
      if (first?.[0] !== "StartTag") continue;
      const [, tag, attributes] = first;
      const id = `${file}:${index}`;
      const filtered: Token[] = [];
      if (id === "test1:68") {
        counts.plaintext++;
      } else if (!/^[a-z][a-z0-9_]*$/.test(tag)) {
        counts.tag++;
      } else {
        const entries = Object.entries(attributes);
        const kept = entries.filter(([name]) => /^[a-z0-9_:-]+$/.test(name));
        if (kept.length === entries.length) continue;
        counts.attribute++;
        if (kept.length) counts.withValidAttribute++;
        filtered.push(["StartTag", tag, Object.fromEntries(kept)]);
      }
      samples.push({
        id,
        input,
        tokens,
        filtered,
        output: sanitize(input, policy),
      });
    }
  }
  expect(counts).toEqual({
    tag: 20,
    attribute: 95,
    plaintext: 1,
    withValidAttribute: 37,
  });
  expect(new Set(samples.map(({ id }) => id)).size).toBe(116);

  const results = await page.evaluate((samples) => {
    // Read names from the DOM. Some names cannot be passed to createElement
    // or setAttribute, and a second HTML parse could change their meaning.
    function read(html: string, id: string) {
      const root = document.createElement("div");
      root.innerHTML = html;
      if (!root.hasChildNodes()) return [];
      const element = root.firstElementChild;
      if (
        !element ||
        root.childNodes.length !== 1 ||
        Array.from(element.childNodes).some(
          (node) => node.nodeType !== Node.TEXT_NODE,
        )
      ) {
        throw new Error(`Unexpected fragment structure in ${id}`);
      }
      const attributes = Object.fromEntries(
        Array.from(element.attributes, ({ name, value }) => [name, value]),
      );
      const tokens = [["StartTag", element.localName, attributes]];
      if (element.textContent) tokens.push(["Character", element.textContent]);
      return tokens;
    }
    return samples.map(({ id, input, output }) => ({
      id,
      original: read(input, id),
      sanitized: read(output, id),
    }));
  }, samples);
  expect(results).toEqual(
    samples.map(({ id, tokens, filtered }) => ({
      id,
      original: tokens,
      sanitized: filtered,
    })),
  );
});

test("keeps adjacent elements, text and valid attributes", async ({ page }) => {
  const input =
    '<h>before</h><a?>text</a?><a a="first" @="remove" 0="last">link</a><z>after</z>';
  const result = await page.evaluate(
    (html) => {
      const actual = document.createElement("div");
      const expected = document.createElement("div");
      actual.innerHTML = html;
      expected.innerHTML =
        '<h>before</h>text<a a="first" 0="last">link</a><z>after</z>';
      return actual.isEqualNode(expected);
    },
    sanitize(input, policy),
  );
  expect(result).toBe(true);
});
