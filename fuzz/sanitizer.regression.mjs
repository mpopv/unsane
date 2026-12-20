import assert from "node:assert/strict";
import { test } from "node:test";
import { fuzz } from "./sanitizer.fuzz.mjs";

test("the fuzz target accepts escaped output longer than the input limit", () => {
  // Escaping each ampersand increases the length from 42,000 to 70,000.
  fuzz(Buffer.from("A & B ".repeat(7_000)));
});

test("the fuzz target still enforces the original input limit", () => {
  assert.throws(() => fuzz(Buffer.alloc(65_537, "a")), RangeError);
});

test("the fuzz target accepts a controlled parser limit error", () => {
  fuzz(Buffer.from(`<p${" x".repeat(257)}>`));
  // The first byte selects the first allowed tag in the fuzz policy.
  fuzz(Buffer.from("A" + "<a>".repeat(1_025)));
});
