import type { CompiledSanitizer, SanitizerOptions } from "../types.js";
import { normalizeText } from "../utils/htmlEntities.js";
import { assertValidInput, compilePolicy } from "./policy.js";
import type { CompiledPolicy } from "./policy.js";
import { tokenize } from "./tokenizer.js";
import { createTreeBuilder } from "./treeBuilder.js";

/** Filter a single HTML fragment. */
export function sanitize(html: string, options?: SanitizerOptions): string {
  return sanitizeWithPolicy(html, compilePolicy(options));
}

/**
 * Compile a reusable sanitizer policy once for repeated calls.
 *
 * The supplied arrays and records are copied into internal lookup tables, so
 * later caller mutations cannot change the compiled policy.
 */
export function createSanitizer(options?: SanitizerOptions): CompiledSanitizer {
  const policy = compilePolicy(options);
  return (html: string) => sanitizeWithPolicy(html, policy);
}

function sanitizeWithPolicy(html: string, policy: CompiledPolicy): string {
  assertValidInput(html, policy.maxInputLength);

  if (!html.includes("<")) return normalizeText(html);

  const tree = createTreeBuilder(policy);
  tokenize(html, tree);
  return tree.finish();
}
