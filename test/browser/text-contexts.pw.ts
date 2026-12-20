import { readFileSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";
import { sanitize } from "../../dist/index.js";

type Context = [number, string, unknown[], string[], string?];
type Fragment = { id: string; html: string };

const elements: Record<string, string[]> = {
  "PLAINTEXT state": ["plaintext"],
  "RCDATA state": ["textarea"],
  "RAWTEXT state": ["xmp"],
  "Script data state": ["script"],
  "CDATA section state": ["svg", "math"],
};

async function checkFragments(page: Page, fragments: Fragment[]) {
  const samples = fragments.map(({ id, html }) => {
    const input = `<p>before</p>${html}<p>after</p>`;
    return { id, input, output: sanitize(input) };
  });

  const differences = await page.evaluate((cases) => {
    const failures = [];
    for (const { id, input, output } of cases) {
      // Template contents stay inert. Let the browser determine where each
      // element ends before removing the element and its contents.
      const source = document.createElement("template");
      source.innerHTML = input;
      const removed = source.content.querySelectorAll(
        "plaintext, textarea, title, style, xmp, script, svg, math",
      );
      if (!removed.length) throw new Error(`Missing source element in ${id}`);
      for (const element of removed) element.remove();
      for (const node of Array.from(source.content.childNodes)) {
        if (node.nodeType === Node.COMMENT_NODE) node.remove();
      }
      source.content.normalize();

      const actual = document.createElement("template");
      actual.innerHTML = output;
      if (!source.content.isEqualNode(actual.content)) {
        failures.push({ id, expected: source.innerHTML, output });
      }
    }
    return failures;
  }, samples);
  expect(differences).toEqual([]);
}

test("checks html5lib text contexts in real HTML elements", async ({
  page,
}) => {
  const { suites }: { suites: { file: string; contexts: Context[] }[] } =
    JSON.parse(readFileSync("test/corpus/html5lib-applicable.json", "utf8"));
  const fragments: Fragment[] = [];
  for (const { file, contexts } of suites) {
    for (const [index, input, , states, lastTag] of contexts) {
      for (const state of states) {
        for (const tag of elements[state]) {
          // Some tokenizer records use xmp as a synthetic end tag in the
          // RCDATA and script states. Use the actual element name there.
          const text =
            lastTag === "xmp" && tag !== "xmp"
              ? input.replace(/xmp/gi, tag)
              : input;
          const body =
            state === "CDATA section state" ? `<![CDATA[${text}]]>` : text;
          const open =
            tag === "script" ? '<script type="application/json">' : `<${tag}>`;
          fragments.push({
            id: `${file}:${index} in ${tag}`,
            html: `${open}${body}</${tag}>`,
          });
        }
      }
    }
  }
  expect(fragments).toHaveLength(398);
  await checkFragments(page, fragments);
});

test("uses the browser boundary for quoted tags, script escapes and CDATA", async ({
  page,
}) => {
  const fragments = [
    '<style title="> </style>">hidden</style>',
    "<textarea title='> </textarea>'>hidden</textarea>",
    '<title>hidden</title data-end="> </title>">visible',
    "<xmp>hidden</xmp data-end='> </xmp>'>visible",
    '<script type="application/json" title="> </script>">hidden</script>',
    '<script type="application/json">hidden</script title="> </script>">visible',
    '<script type="application/json"><!--escaped</script>visible',
    '<script type="application/json"><!--<ScRiPt>double</sCrIpT ><b>hidden</b>--></script>',
    '<script type="application/json"><!--<script>double</script><b>hidden to EOF</b>',
    '<script type="application/json"><!--<script>--!></script>hidden</script>visible',
    '<script type="application/json"><!--<script>--></script>visible',
    "<!-- comment --!>visible<style>hidden</style>",
    "<style>hidden</stylex>still hidden</StYlE\t>visible",
    "<plaintext>hidden</plaintext><b>hidden to EOF</b>",
    "<svg><![CDATA[</svg><p>hidden</p>]]></svg>",
    "<math><![CDATA[</math><p>hidden</p>]]></math>",
    "<svg><![CDATA[</svg>hidden to EOF",
    "<math><![CDATA[</math>hidden to EOF",
    "<svg><!-- <![CDATA[ --></svg>visible",
    '<svg><g data-id="<![CDATA["></g></svg>visible',
    '<svg><g data-id="</svg>">hidden</g></svg>visible',
    "<svg><svg><svg/></svg><text>hidden</text></svg>visible",
    "<math><!-- </math> --><math></math><mi>hidden</mi></math>visible",
  ];
  await checkFragments(
    page,
    fragments.map((html) => ({ id: html, html })),
  );
});
