import { checkAttributeCount } from "./limits.js";
import {
  asciiLowercase,
  findCommentEnd,
  findSkippedContentEnd,
  findTagEnd,
  TAG_NAME_DELIMITER,
} from "./rawText.js";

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

export type ParsedAttribute = [
  name: string,
  value: string,
  hasValue: boolean,
  hadNull?: true,
];

export interface TokenHandler {
  /** Discard an element with its content before allocating any attributes. */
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

/**
 * Read one fragment from left to right. Pass each complete token to the
 * handler as soon as it is available. Text and values still contain their
 * original character references. The handler decides which elements to skip.
 */
export function tokenize(html: string, handler: TokenHandler): void {
  let position = 0;
  let textStart = 0;

  // Scratch values below are always assigned before they are read.
  let state = ParserState.Text;
  let tagNameBuffer: string;
  let attrNameBuffer = "";
  let attrValueStart = 0;
  let isClosingTag: boolean;
  let inQuote = "";
  let currentAttrs: ParsedAttribute[] = [];

  function emitText(end: number): void {
    if (end > textStart) handler.text(html.slice(textStart, end));
  }

  function takeAttribute(value: string, hasValue: boolean): void {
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
    if (isClosingTag) {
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
          if (!isClosingTag && handler.skipElement?.(tagNameBuffer)) {
            const openTagEnd = findTagEnd(html, nameStart);
            position = findSkippedContentEnd(
              html,
              tagNameBuffer,
              openTagEnd,
              nameStart,
            );
            state = ParserState.Text;
            textStart = position + 1;
          } else {
            position = nameStart + tagNameBuffer.length - 1;
            state = ParserState.AttrName;
          }
        } else if (
          char === "!" ||
          char === "?" ||
          (isClosingTag && nameStart < html.length)
        ) {
          // Ignore comments, declarations and empty or invalid end tags.
          position = html.startsWith("!--", position)
            ? findCommentEnd(html, position)
            : findTagEnd(html, position);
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
          attrNameBuffer += char;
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
