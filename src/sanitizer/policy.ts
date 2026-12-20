import { DEFAULT_OPTIONS } from "./config.js";
import { shouldSkipElementContent } from "./rawText.js";
import type { SanitizerOptions } from "../types.js";
import {
  decode,
  escape,
  normalizeAttributeValue,
} from "../utils/htmlEntities.js";
import {
  checkUrlAttributeValue,
  isUrlAttribute,
} from "../utils/securityUtils.js";

export type ParsedAttribute = [name: string, value: string, hasValue: boolean];

export interface CompiledPolicy {
  allowedTags: Set<string>;
  allowedAttributes: Map<string, Set<string>>;
  maxInputLength: number;
}

type SerializedAttribute = [
  name: string,
  value: string,
  hasValue: boolean,
  serializedValue?: string,
];

const UNSAFE_ATTRIBUTE_CHARS_PATTERN =
  // eslint-disable-next-line no-control-regex
  /[\0-\x08\x0b\x0e-\x1f\x7f-\x9f\u200e\u200f\ufeff]/;
const UNSUPPORTED_ELEMENTS = new Set(["body", "form", "head", "html"]);
const UNSUPPORTED_ATTRIBUTES = new Set(
  "accesskey attributionsrc autofocus commandfor form formaction formenctype formmethod formnovalidate formtarget http-equiv imagesrcset is nonce ping popover popovertarget popovertargetaction slot srcdoc srcset style tabindex xmlns".split(
    " ",
  ),
);

function invalid(name: string): never {
  throw new TypeError(`Invalid ${name}.`);
}

function checkRecord(value: unknown, name: string): void {
  if (typeof value !== "object" || value === null) invalid(name);
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== null && prototype !== Object.prototype) invalid(name);
}

function supportedTag(name: string): boolean {
  return (
    /^[a-z][a-z0-9_]*$/.test(name) &&
    !UNSUPPORTED_ELEMENTS.has(name) &&
    !shouldSkipElementContent(name)
  );
}

function supportedAttribute(name: string): boolean {
  return (
    /^[a-z0-9_:-]+$/.test(name) &&
    !UNSUPPORTED_ATTRIBUTES.has(name) &&
    !name.startsWith("on") &&
    !name.startsWith("xlink:") &&
    !name.startsWith("xmlns:")
  );
}

function normalizeStringList(
  values: unknown,
  optionName: string,
  supported: (name: string) => boolean,
): Set<string> {
  if (!Array.isArray(values)) invalid(optionName);

  const normalized = new Set<string>();
  for (const value of values) {
    if (typeof value !== "string") invalid(optionName);
    const name = value.toLowerCase();
    if (!supported(name)) invalid(`${optionName} entry "${value}"`);
    normalized.add(name);
  }
  return normalized;
}

function normalizeAllowedAttributes(
  attributes: Record<string, string[]>,
): Map<string, Set<string>> {
  checkRecord(attributes, "allowedAttributes");
  const normalized = new Map<string, Set<string>>();
  for (const [tagName, attrs] of Object.entries(attributes)) {
    const tag = tagName.toLowerCase();
    if (tag !== "*" && !supportedTag(tag))
      invalid(`allowedAttributes key "${tagName}"`);
    const names = normalized.get(tag) ?? new Set<string>();
    for (const attr of normalizeStringList(
      attrs,
      `allowedAttributes.${tagName}`,
      supportedAttribute,
    )) {
      names.add(attr);
    }
    normalized.set(tag, names);
  }
  return normalized;
}

function normalizePolicy(options: SanitizerOptions): CompiledPolicy {
  checkRecord(options, "options");
  for (const name of Object.keys(options)) {
    if (!Object.prototype.hasOwnProperty.call(DEFAULT_OPTIONS, name)) {
      throw new TypeError(`Unknown sanitizer option "${name}".`);
    }
  }

  const {
    allowedTags = DEFAULT_OPTIONS.allowedTags,
    allowedAttributes = DEFAULT_OPTIONS.allowedAttributes,
    maxInputLength = DEFAULT_OPTIONS.maxInputLength,
  } = options;
  if (
    maxInputLength !== Infinity &&
    (!Number.isSafeInteger(maxInputLength) || maxInputLength < 0)
  ) {
    throw new RangeError(
      "maxInputLength must be a non-negative safe integer or Infinity.",
    );
  }

  return {
    allowedTags: normalizeStringList(allowedTags, "allowedTags", supportedTag),
    allowedAttributes: normalizeAllowedAttributes(allowedAttributes),
    maxInputLength,
  };
}

let defaultPolicy: CompiledPolicy | undefined;

export function compilePolicy(options?: SanitizerOptions): CompiledPolicy {
  if (options !== undefined) return normalizePolicy(options);
  return (defaultPolicy ??= normalizePolicy(DEFAULT_OPTIONS));
}

export function assertValidInput(
  html: unknown,
  maxInputLength: number,
): asserts html is string {
  if (typeof html !== "string") invalid("html");

  if (Number.isFinite(maxInputLength) && html.length > maxInputLength) {
    throw new RangeError(
      `Input length ${html.length} exceeds maxInputLength ${maxInputLength}.`,
    );
  }
}

function safeTarget(value: string): "_blank" | "_self" | undefined {
  const target = value.trim().toLowerCase();
  return target === "_blank" || target === "_self" ? target : undefined;
}

function mergeSafeRel(value: string): string {
  const relTokens = value
    .split(/\s+/)
    .map((token) => token.toLowerCase())
    .filter((token) => token && token !== "opener");

  for (const requiredToken of ["noopener", "noreferrer"]) {
    if (!relTokens.includes(requiredToken)) relTokens.push(requiredToken);
  }

  return relTokens.join(" ");
}

export function serializeAttributes(
  attributes: ParsedAttribute[],
  tagName: string,
  policy: CompiledPolicy,
): string {
  const tagAllowedAttributes = policy.allowedAttributes.get(tagName);
  const globalAttributes = policy.allowedAttributes.get("*");
  const output: SerializedAttribute[] = [];
  const seen = new Set<string>();
  let hasBlankTarget = false;

  for (let [name, value, hasValue] of attributes) {
    // Browsers keep only the first occurrence of a name, so a rejected first
    // value must not let a later duplicate take its place.
    if (seen.has(name)) continue;
    seen.add(name);

    if (!tagAllowedAttributes?.has(name) && !globalAttributes?.has(name)) {
      continue;
    }

    const rawValue = value;
    value = decode(value);
    let keepReferences = true;
    if (isUrlAttribute(name)) {
      const urlCheck = checkUrlAttributeValue(value);
      if (urlCheck === undefined) continue;
      keepReferences = urlCheck;
    } else if (value && UNSAFE_ATTRIBUTE_CHARS_PATTERN.test(value)) {
      continue;
    }

    if (name === "target" && hasValue) {
      const target = safeTarget(value);
      if (!target) continue;
      value = target;
      hasBlankTarget = target === "_blank";
    }

    output.push([
      name,
      value,
      hasValue,
      keepReferences && name !== "target"
        ? normalizeAttributeValue(rawValue)
        : undefined,
    ]);
  }

  if (tagName === "a" && hasBlankTarget) {
    const relAttribute = output.find(([name]) => name === "rel");
    if (relAttribute) {
      relAttribute[1] = mergeSafeRel(relAttribute[1]);
      relAttribute[2] = true;
      relAttribute[3] = undefined;
    } else {
      output.push(["rel", "noopener noreferrer", true]);
    }
  }

  return output
    .map(([name, value, hasValue, serializedValue]) =>
      hasValue ? ` ${name}="${serializedValue ?? escape(value)}"` : ` ${name}`,
    )
    .join("");
}
