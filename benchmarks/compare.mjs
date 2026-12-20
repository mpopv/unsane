import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { cpus } from "node:os";
import { setImmediate } from "node:timers/promises";
import { fileURLToPath } from "node:url";

const plain = "A short message with ordinary punctuation. ".repeat(3);
const card =
  '<div class="card"><h2>Title</h2><p>Hello <strong>world</strong>.</p><a href="/docs">Docs</a></div>';
const discardedAttributes = Array.from(
  { length: 40 },
  (_, index) => `data-${index}="value-${index}"`,
).join(" ");

const workloads = [
  { name: "plain text", input: plain, expected: plain, iterations: 100_000 },
  { name: "card", input: card, expected: card, iterations: 500 },
  {
    name: "references and links",
    input:
      '<p id="sample">Caf&#233; &amp; Tea &#9749; | &#x1F4BB; <a href="/docs?q=1&amp;page=2">Read</a></p>'.repeat(
        64,
      ),
    expected:
      '<p>Café &amp; Tea ☕ | 💻 <a href="/docs?q=1&amp;page=2">Read</a></p>'.repeat(
        64,
      ),
    iterations: 20,
  },
  {
    name: "attributes",
    input: `<a ${discardedAttributes} href="https://example.com">link</a>`,
    expected: '<a href="https://example.com">link</a>',
    iterations: 150,
  },
  {
    name: "discard scripts",
    input:
      '<script type="text/javascript">example()</script>'.repeat(32) +
      "<p>Keep me</p>",
    expected: "<p>Keep me</p>",
    iterations: 100,
  },
  {
    name: "mismatched nesting",
    input: "<div>".repeat(64) + "text" + "</span>".repeat(64),
    expected: "<div>".repeat(64) + "text" + "</div>".repeat(64),
    iterations: 50,
  },
];

// Each child loads only the library it measures.
async function configure(library) {
  const allowedTags = ["p", "div", "span", "strong", "a", "h2"];
  const attributes = ["class", "href"];
  const policy = { allowedTags, allowedAttributes: { "*": attributes } };

  if (library === "unsane") {
    const { createSanitizer } = await import("../dist/index.js");
    return createSanitizer(policy);
  }
  if (library === "sanitize-html") {
    const { default: sanitize } = await import("sanitize-html");
    const options = {
      ...policy,
      allowedSchemes: ["http", "https", "mailto", "tel", "ftp", "sms"],
      allowProtocolRelative: false,
    };
    return (html) => sanitize(html, options);
  }
  assert.equal(library, "dompurify + jsdom");
  const { default: createDOMPurify } = await import("dompurify");
  const { JSDOM } = await import("jsdom");
  const purify = createDOMPurify(new JSDOM("").window);
  purify.setConfig({
    ALLOWED_TAGS: allowedTags,
    ALLOWED_ATTR: attributes,
    ALLOW_ARIA_ATTR: false,
    ALLOW_DATA_ATTR: false,
  });
  return (html) => purify.sanitize(html);
}

async function measure(library, { name, input, expected, iterations }) {
  const sanitize = await configure(library);
  assert.equal(sanitize(input), expected, `${library} / ${name}`);

  function batch() {
    let length = 0;
    const start = performance.now();
    for (let i = 0; i < iterations; i++) length += sanitize(input).length;
    const elapsed = performance.now() - start;
    assert.equal(length, iterations * expected.length);
    return elapsed;
  }

  batch();
  const samplesMs = [];
  for (let i = 0; i < 5; i++) {
    await setImmediate();
    samplesMs.push(batch());
  }
  const medianMs = samplesMs.toSorted((a, b) => a - b)[2];
  return {
    name,
    library,
    inputBytes: Buffer.byteLength(input),
    iterations,
    samplesMs,
    opsPerSecond: (iterations * 1000) / medianMs,
    peakRssKiB: process.resourceUsage().maxRSS,
  };
}

if (process.argv[2] === "--measure") {
  const result = await measure(process.argv[3], workloads[process.argv[4]]);
  console.log(JSON.stringify(result));
} else {
  const versions = {};
  for (const library of ["unsane", "sanitize-html", "dompurify", "jsdom"]) {
    const dir = library === "unsane" ? ".." : `../node_modules/${library}`;
    const file = new URL(`${dir}/package.json`, import.meta.url);
    versions[library] = JSON.parse(readFileSync(file, "utf8")).version;
  }
  const environment = {
    node: process.version,
    platform: process.platform,
    arch: process.arch,
    cpu: cpus()[0]?.model,
    versions,
  };
  const results = [];
  for (const index of workloads.keys()) {
    for (const library of ["unsane", "sanitize-html", "dompurify + jsdom"]) {
      const output = execFileSync(process.execPath, [
        fileURLToPath(import.meta.url),
        "--measure",
        library,
        String(index),
      ]);
      results.push(JSON.parse(output));
    }
  }
  if (process.argv.includes("--json")) {
    console.log(JSON.stringify({ environment, results }, null, 2));
  } else {
    console.log(environment);
    console.table(
      results.map(
        ({ name, library, inputBytes, opsPerSecond, peakRssKiB }) => ({
          workload: name,
          library,
          bytes: inputBytes,
          "ops/sec": Math.round(opsPerSecond),
          "peak RSS (MiB)": (peakRssKiB / 1024).toFixed(1),
        }),
      ),
    );
  }
}
