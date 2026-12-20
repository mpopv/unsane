import { checkAttributeCount } from "./limits.js";
import {
  asciiLowercase,
  findCdataEnd,
  findCommentEnd,
  findRawTextEnd,
  findTagEnd,
  TAG_NAME_DELIMITER,
} from "./rawText.js";
import { findScriptEnd } from "./scriptData.js";
import { decodeText } from "../utils/htmlEntities.js";

const enum ParserState {
  Text,
  TagStart,
  TagEnd,
  AttrName,
  AfterAttrName,
  AttrValueStart,
  AttrValue,
}

const HTML_SPACE = /[ \t\n\f\r]/;

export type TextState =
  | "PLAINTEXT state"
  | "RCDATA state"
  | "RAWTEXT state"
  | "Script data state"
  | "CDATA section state";

export type ParsedAttribute = [
  name: string,
  value: string,
  hasValue: boolean,
  hadNull?: true,
];

export interface TokenHandler {
  /** Discard an element with its content without storing its attributes. */
  skipElement?(name: string): boolean;
  text(value: string): void;
  startTag(
    name: string,
    attributes: ParsedAttribute[],
    selfClosing: boolean,
  ): void;
  endTag(name: string): void;
}

// HTML replaces NUL in tag names, attribute names and attribute values.
// A data-state text token keeps the original character.
function replaceNulls(value: string): string {
  return value.replace(/\0/g, "\uFFFD");
}

function readTagName(html: string, position: number): string {
  let end = position + 1;
  while (end < html.length && !TAG_NAME_DELIMITER.test(html[end])) end++;
  return asciiLowercase(replaceNulls(html.slice(position, end)));
}

function textEnd(
  html: string,
  start: number,
  name: string,
  state: TextState,
): number {
  if (state === "CDATA section state") return findCdataEnd(html, start);
  if (state === "PLAINTEXT state") return html.length;
  if (state === "Script data state") return findScriptEnd(html, start, name);
  return findRawTextEnd(html, start, name);
}

/** Consume text in a fragment context. Resume in data at the end tag. */
function readInitialText(
  html: string,
  handler: TokenHandler,
  state: TextState,
  name: string,
): number {
  const cdata = state === "CDATA section state";
  // Only an ASCII letter sequence can form an appropriate text end tag.
  const end =
    cdata || /^[a-z]+$/.test(name)
      ? textEnd(html, 0, name, state)
      : html.length;
  if (end > 0) {
    const text = html.slice(0, end);
    const value = cdata ? text : replaceNulls(text);
    handler.text(
      state === "RCDATA state"
        ? decodeText(value)
        : value.replace(/\r\n?/g, "\n"),
    );
  }
  return cdata ? Math.min(end + 3, html.length) : end;
}

function skippedTextEnd(html: string, start: number, name: string): number {
  // RCDATA and RAWTEXT differ only in how they decode discarded text.
  const state =
    name === "script"
      ? "Script data state"
      : name === "plaintext"
        ? "PLAINTEXT state"
        : "RAWTEXT state";
  return textEnd(html, start, name, state);
}

/**
 * Emit decoded text and complete tags. Attribute values keep their original
 * references until the handler selects the attributes it needs.
 */
export function tokenize(
  html: string,
  handler: TokenHandler,
  initialState?: TextState,
  lastStartTag = "",
): void {
  let position = initialState
    ? readInitialText(html, handler, initialState, lastStartTag)
    : 0;
  let textStart = position;

  // Scratch values below are always assigned before they are read.
  let state = ParserState.Text;
  let tagNameBuffer: string;
  let attrNameBuffer = "";
  let attrValueStart = 0;
  let isClosingTag: boolean;
  let skipping = false;
  let foreignName = "";
  let foreignDepth = 0;
  let inQuote = "";
  let currentAttrs: ParsedAttribute[] = [];

  function emitText(end: number): void {
    if (!skipping && end > textStart)
      handler.text(decodeText(html.slice(textStart, end)));
  }

  function takeAttribute(value: string, hasValue: boolean): void {
    if (skipping) {
      attrNameBuffer = "";
      return;
    }
    checkAttributeCount(currentAttrs.length + 1);
    const name = asciiLowercase(replaceNulls(attrNameBuffer));
    // The policy must distinguish a source NUL from a literal U+FFFD.
    currentAttrs.push(
      value.includes("\0")
        ? [name, replaceNulls(value), hasValue, true]
        : [name, value, hasValue],
    );
    attrNameBuffer = "";
  }

  function finishTag(selfClosing = false): void {
    if (skipping) {
      // Read both tag boundaries with the normal attribute states. A quoted
      // ">" cannot close either tag. Skip the intervening text in one scan.
      if (foreignDepth || tagNameBuffer === "svg" || tagNameBuffer === "math") {
        // Read foreign markup with the same tag, attribute and comment states.
        // Only an end tag at the outer depth returns to ordinary content.
        if (!foreignDepth) foreignName = tagNameBuffer;
        if (tagNameBuffer === foreignName) {
          if (isClosingTag) foreignDepth--;
          else if (!selfClosing) foreignDepth++;
        }
      } else if (!isClosingTag) {
        const end = skippedTextEnd(html, position + 1, tagNameBuffer);
        if (end < html.length) {
          // The scanner has already matched "</" and the complete name.
          position = end + 1 + tagNameBuffer.length;
          isClosingTag = true;
          state = ParserState.AttrName;
          return;
        }
        position = html.length - 1;
      }
      skipping = foreignDepth > 0;
    } else if (isClosingTag) {
      handler.endTag(tagNameBuffer);
    } else {
      handler.startTag(tagNameBuffer, currentAttrs, selfClosing);
    }

    currentAttrs = [];
    state = ParserState.Text;
    textStart = position + 1;
  }

  // Main parsing loop
  while (position < html.length) {
    const char = html[position];

    switch (state) {
      case ParserState.Text:
        if (char === "<") {
          emitText(position);
          // Keep the "<" as pending text in case no tag follows it.
          textStart = position;
          state = ParserState.TagStart;
        }
        break;

      case ParserState.TagStart: {
        isClosingTag = char === "/";
        const nameStart = isClosingTag ? position + 1 : position;
        if (/[a-zA-Z]/.test(html.charAt(nameStart))) {
          tagNameBuffer = readTagName(html, nameStart);
          if (!isClosingTag && !foreignDepth)
            skipping = !!handler.skipElement?.(tagNameBuffer);
          position = nameStart + tagNameBuffer.length - 1;
          state = ParserState.AttrName;
        } else if (
          char === "!" ||
          char === "?" ||
          (isClosingTag && nameStart < html.length)
        ) {
          // Ignore comments, declarations and empty or invalid end tags.
          if (foreignDepth && html.startsWith("![CDATA[", position)) {
            position = Math.min(
              findCdataEnd(html, position + 8) + 2,
              html.length - 1,
            );
          } else {
            position = html.startsWith("!--", position)
              ? findCommentEnd(html, position)
              : findTagEnd(html, position);
          }
          state = ParserState.Text;
          textStart = position + 1;
        } else {
          // Keep a stray "<" or trailing "</" as text. Read this character
          // again so that a second "<" can start a tag.
          state = ParserState.Text;
          continue;
        }
        break;
      }

      case ParserState.AttrName:
      case ParserState.AfterAttrName:
        if (HTML_SPACE.test(char)) {
          // A value can still follow whitespace after the attribute name.
          state = ParserState.AfterAttrName;
        } else if (char === "=" && attrNameBuffer) {
          state = ParserState.AttrValueStart;
        } else if (char === ">") {
          if (attrNameBuffer) takeAttribute("", false);
          finishTag();
        } else if (char === "/") {
          if (attrNameBuffer) takeAttribute("", false);
          state = ParserState.TagEnd;
        } else {
          if (state === ParserState.AfterAttrName && attrNameBuffer)
            takeAttribute("", false);
          // For a discarded tag we only need to know if a name has started.
          attrNameBuffer = skipping ? char : attrNameBuffer + char;
          state = ParserState.AttrName;
        }
        break;

      case ParserState.AttrValueStart:
        if (char === '"' || char === "'") {
          inQuote = char;
          attrValueStart = position + 1;
          state = ParserState.AttrValue;
        } else if (HTML_SPACE.test(char)) {
          // Just skip whitespace
        } else if (char === ">") {
          takeAttribute("", true);
          finishTag();
        } else {
          // Unquoted attribute value
          attrValueStart = position;
          state = ParserState.AttrValue;
        }
        break;

      case ParserState.AttrValue:
        if (inQuote && char === inQuote) {
          // End of quoted attribute
          takeAttribute(html.slice(attrValueStart, position), true);
          inQuote = "";
          state = ParserState.AttrName;
        } else if (!inQuote && (char === ">" || HTML_SPACE.test(char))) {
          // End of unquoted attribute
          takeAttribute(html.slice(attrValueStart, position), true);

          if (char === ">") {
            finishTag();
          } else {
            state = ParserState.AttrName;
          }
        }
        break;

      case ParserState.TagEnd:
        if (char === ">") {
          finishTag(true);
        } else {
          // Like browsers, a "/" not followed by ">" separates attributes.
          state = ParserState.AttrName;
          continue;
        }
        break;
    }

    position++;
  }

  // Handle any remaining text, including a trailing "<"; unterminated tags
  // remain discarded.
  if (state === ParserState.Text || state === ParserState.TagStart) {
    emitText(html.length);
  }
}
