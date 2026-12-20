import { expect, test } from "@playwright/test";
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
      return {
        output,
        sameDom: before.isEqualNode(after),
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
      sameDom: true,
      sameLink: true,
      sameImage: true,
    })),
  );
});
