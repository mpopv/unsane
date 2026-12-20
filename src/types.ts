/**
 * Public interfaces for the HTML sanitizer
 */

export interface SanitizerOptions {
  /**
   * Replaces all default tag names. Unsupported names cause a TypeError.
   */
  allowedTags?: string[];

  /**
   * Replaces the complete default map, including global attributes.
   * A special "*" key can be used for attributes allowed on all elements
   *
   * URL-bearing attributes use Unsane's fixed conservative protocol allowlist.
   */
  allowedAttributes?: Record<string, string[]>;

  /**
   * Maximum input length in UTF-16 code units. Use a non-negative safe integer.
   * Set to Infinity to disable the length check for trusted, bounded inputs.
   * The limits on nesting and attribute counts still apply.
   */
  maxInputLength?: number;
}

/** A sanitizer whose policy has already been normalized and compiled. */
export type CompiledSanitizer = (html: string) => string;
