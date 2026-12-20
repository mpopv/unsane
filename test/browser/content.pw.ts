import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import { sanitize } from "../../dist/index.js";

test("the browser module preserves permitted content and destinations", async ({
  page,
}) => {
  // Load the compiled ES modules directly. No server or browser bundle is needed.
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === "/news/") {
      return route.fulfill({
        contentType: "text/html",
        body: "<!doctype html>",
      });
    }
    if (/^\/(?:sanitizer\/|utils\/)?[a-z]+\.js$/i.test(url.pathname)) {
      return route.fulfill({
        path: `dist${url.pathname}`,
        contentType: "text/javascript",
      });
    }
    return route.abort();
  });
  await page.goto("https://unsane.test/news/");

  const fragments = [
    '<p class = "lead"><a href = "/docs"><strong>Docs</strong></a></p>',
    '<img src = "/photo.jpg" alt = "Lake" width=80 height=60>',
    '<img src=lake.jpg alt="👩‍💻 می‌روم">',
    '<img src="../lake.jpg" alt="👩&#8205;💻 &amp; sky">',
    "<a href\t=\n'../docs?q=2&amp;page=3' class=link>Read <em>more</em></a>",
    "<ul><li>One</li><li><code>A &amp; B</code></li></ul>",
    "<table><tr><th>Day</th><td>Monday</td></tr></table>",
    "<pre><code>first line\n  next line</code></pre>",
    "<p>Caf&eacute; &NotEqualTilde; &amp;copy; &#13; &#10;</p>",
    '<img alt="&copy=1 &copyx &copy; &NotEqualTilde; &#13; &amp;copy;">',
    '<a href="/caf&eacute;?q=&copy;&amp;lang=fr">Caf&eacute;</a>',
    "<p>First</br>Second</p>",
    "A trailing </",
  ];

  const results = await page.evaluate(async (inputs) => {
    const entry = "/index.js";
    const { sanitize } = (await import(
      entry
    )) as typeof import("../../dist/index.js");
    return inputs.map((html) => {
      const output = sanitize(html);
      const before = document.createElement("div");
      const after = document.createElement("div");
      before.innerHTML = html;
      after.innerHTML = output;
      if (!before.isEqualNode(after)) {
        throw new Error(
          `DOM changed for ${html}\nBefore: ${before.innerHTML}\nAfter: ${after.innerHTML}`,
        );
      }
      return {
        output,
        sameLink:
          before.querySelector("a")?.href === after.querySelector("a")?.href,
        sameImage:
          before.querySelector("img")?.src === after.querySelector("img")?.src,
      };
    });
  }, fragments);

  expect(results).toEqual(
    fragments.map((html) => ({
      output: sanitize(html),
      sameLink: true,
      sameImage: true,
    })),
  );
});

test("keeps an ambiguous ampersand in a URL literal in every browser", async ({
  page,
}) => {
  // Chromium can read &copy= as ©= in the original fragment. The HTML
  // named character reference state requires a literal & before this name.
  const output = sanitize(
    '<a href="/caf&eacute;?q=&copy=1&amp;lang=fr">Café</a>',
  );
  const href = await page.evaluate((html) => {
    const container = document.createElement("div");
    container.innerHTML = html;
    return container.querySelector("a")?.getAttribute("href");
  }, output);
  expect(href).toBe("/café?q=&copy=1&lang=fr");
});

test("preserves the browser text for every named reference", async ({
  page,
}) => {
  const names = Object.keys(
    JSON.parse(readFileSync("test/corpus/whatwg-entities.json.txt", "utf8")),
  );
  expect(names).toHaveLength(2_231);
  const input = names.join("|");
  const output = sanitize(input);
  expect(sanitize(output)).toBe(output);
  const { before, after } = await page.evaluate(
    ({ input, output }) => {
      const container = document.createElement("div");
      container.innerHTML = input;
      const before = container.textContent;
      container.innerHTML = output;
      return { before, after: container.textContent };
    },
    { input, output },
  );
  expect(after).toBe(before);
});
