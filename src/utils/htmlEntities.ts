import { LEGACY_NAME, NAMED_REFERENCES } from "./namedReferences.js";

const REFERENCE_PATTERN = /&(?:#(?:[xX][\dA-Fa-f]+|\d+);?|[0-9A-Za-z]+;?)/g;

const WINDOWS_1252_REPLACEMENTS =
  "€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008DŽ\u008F\u0090‘’“”•–—˜™š›œ\u009DžŸ";

const CHAR_TO_NAMED: Record<string, string> = {
  '"': "quot",
  "&": "amp",
  "<": "lt",
  ">": "gt",
  "'": "apos",
};

// Characters to always escape for security reasons
const ESCAPE_CHARS = /["'&<>`]/g;
// Keep HTML whitespace but drop other controls in text.
// eslint-disable-next-line no-control-regex
const TEXT_CONTROLS = /[\0-\x08\x0b\x0e-\x1f\x7f-\x9f]/g;

/** Convert an HTML numeric reference code point to a string. */
function codePointToString(codePoint: number): string {
  if (codePoint === 0 || codePoint > 0x10ffff) return "\uFFFD";
  if (codePoint >= 0xd800 && codePoint <= 0xdfff) return "\uFFFD";

  if (codePoint >= 0x80 && codePoint <= 0x9f) {
    return WINDOWS_1252_REPLACEMENTS[codePoint - 0x80];
  }

  return String.fromCodePoint(codePoint);
}

function decodeReferences(text: string, attribute: boolean): string {
  return text.replace(REFERENCE_PATTERN, (reference, index: number) => {
    if (reference[1] === "#") {
      const hexadecimal = reference[2] === "x" || reference[2] === "X";
      return codePointToString(
        parseInt(reference.slice(hexadecimal ? 3 : 2), hexadecimal ? 16 : 10),
      );
    }

    if (reference.endsWith(";")) {
      const name = reference.slice(1, -1);
      if (Object.prototype.hasOwnProperty.call(NAMED_REFERENCES, name)) {
        return NAMED_REFERENCES[name];
      }
    }

    // A shorter legacy prefix can still match, as in &notit; in text.
    const legacy = LEGACY_NAME.exec(reference);
    if (!legacy) return reference;
    const end = legacy[0].length;
    if (attribute && /[=0-9A-Za-z]/.test(text.charAt(index + end))) {
      return reference;
    }
    return NAMED_REFERENCES[legacy[1]] + reference.slice(end);
  });
}

function escapeCharacter(char: string): string {
  if (char === "'") return "&#x27;";
  if (char === "`") return "&#x60;";
  return `&${CHAR_TO_NAMED[char]};`;
}

/**
 * Options for entity encoding
 */
export interface EncodeOptions {
  useNamedReferences?: boolean; // Use named entities like &lt; instead of &#x3C;
  decimal?: boolean; // Use decimal (&#38;) instead of hex (&#x26;)
  encodeEverything?: boolean; // Encode all characters, not just special ones
}

/**
 * Unified encode/escape function for HTML entities
 *
 * @param text Text to encode
 * @param options Encoding options
 * @returns Encoded text
 */
export function encode(text: string, options: EncodeOptions = {}): string {
  const {
    useNamedReferences = false,
    decimal = false,
    encodeEverything = false,
  } = options;

  // `u` keeps astral characters whole; `[\s\S]` also matches line breaks.
  const pattern = encodeEverything ? /[\s\S]/gu : /["&<>']/g;

  return text.replace(pattern, (char) => {
    // Use named references if requested and available
    if (useNamedReferences && CHAR_TO_NAMED[char]) {
      return `&${CHAR_TO_NAMED[char]};`;
    }

    // Otherwise use numeric encoding
    const codePoint = char.codePointAt(0)!;
    return decimal
      ? `&#${codePoint};`
      : `&#x${codePoint.toString(16).toUpperCase()};`; // Use uppercase for hex
  });
}

/**
 * Escape special characters to prevent XSS
 * Uses named references for the minimal context-safe character set.
 */
export function escape(text: string): string {
  return text.replace(ESCAPE_CHARS, escapeCharacter);
}

/** Decode HTML character references once, using the rules for text. */
export function decode(text: string): string {
  return decodeReferences(text, false);
}

/** HTML normalizes source line endings before it reads character references. */
export function decodeAttributeValue(text: string): string {
  return decodeReferences(text.replace(/\r\n?/g, "\n"), true);
}

/** A raw carriage return would become a line feed when a browser reads it. */
export function escapeDecoded(text: string): string {
  return escape(text).replace(/\r/g, "&#13;");
}

export function decodeText(text: string): string {
  return decode(text.replace(/\r\n?/g, "\n"));
}

export function serializeText(text: string): string {
  return escapeDecoded(text.replace(TEXT_CONTROLS, ""));
}

export function normalizeText(text: string): string {
  return serializeText(decodeText(text));
}
