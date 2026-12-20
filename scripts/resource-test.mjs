import assert from "node:assert/strict";
import { sanitize } from "../dist/index.js";
import { DEFAULT_MAX_INPUT_LENGTH as limit } from "../dist/sanitizer/config.js";

// Use the public entry point and the default policy. The npm script limits
// the V8 old generation for the entire run, including input and output.
function repeatToLimit(fragment) {
  return fragment.repeat(Math.floor(limit / fragment.length));
}

for (const [fragment, expected] of [
  ["<p>Hello</p>", "<p>Hello</p>"],
  ["<!--x-->", ""],
  ["<!--x--!>", ""],
  ["<script><!--<script></script>hidden--></script>", ""],
  ["<svg><![CDATA[</svg>hidden]]></svg>", ""],
  ["&", "&amp;"],
  ["<", "&lt;"],
  ["&lt;", "&lt;"],
  ["<br>", "<br />"],
]) {
  const input = repeatToLimit(fragment);
  const output = sanitize(input);
  assert.equal(
    output.length,
    (input.length / fragment.length) * expected.length,
  );
  assert.ok(output === expected.repeat(input.length / fragment.length));
}

// Each request is within the input length limit. The parser must stop
// before it creates an entry for each tag or attribute.
assert.throws(
  () => sanitize(repeatToLimit("<span>")),
  /Too many open elements/,
);
assert.throws(
  () => sanitize(`<p${" a".repeat(Math.floor((limit - 3) / 2))}>`),
  /Too many attributes/,
);

console.log(`Resource checks passed with inputs up to ${limit} code units.`);
