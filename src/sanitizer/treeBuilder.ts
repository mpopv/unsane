import { serializeText } from "../utils/htmlEntities.js";
import { checkElementDepth } from "./limits.js";
import { serializeAttributes } from "./policy.js";
import type { CompiledPolicy } from "./policy.js";
import { shouldSkipElementContent } from "./rawText.js";
import type { TokenHandler } from "./tokenizer.js";

const VOID_ELEMENTS = new Set(
  "area base br col embed hr img input link meta param source track wbr".split(
    " ",
  ),
);

const PARAGRAPH_CLOSING_START_PATTERN =
  /^(address|article|aside|blockquote|div|dl|fieldset|footer|form|h[1-6]|header|hgroup|hr|main|menu|nav|ol|p|pre|section|table|ul)$/;
const HEADING_PATTERN = /^h[1-6]$/;

interface TreeBuilder extends TokenHandler {
  finish(): string;
}

/**
 * Repair and serialize the permitted tree as tokens arrive. Keep only open
 * elements on the stack. A per-name index avoids repeated scans for end tags.
 */
export function createTreeBuilder(policy: CompiledPolicy): TreeBuilder {
  const stack: string[] = [];
  // Stryker disable next-line ArrayDeclaration: entries below the stack bottom are never popped.
  const previousOpenTagIndexes: number[] = [];
  const lastOpenTagIndex = new Map<string, number>();

  // Output buffer
  const output: string[] = [];

  function openTagIndex(tagName: string): number {
    return lastOpenTagIndex.get(tagName) ?? -1;
  }

  function pushOpenTag(tagName: string): void {
    previousOpenTagIndexes.push(openTagIndex(tagName));
    lastOpenTagIndex.set(tagName, stack.length);
    stack.push(tagName);
  }

  function closeStackFrom(index: number): void {
    while (stack.length > index) {
      const openTag = stack.pop()!;
      output.push(`</${openTag}>`);

      const previous = previousOpenTagIndexes.pop()!;
      if (previous === -1) lastOpenTagIndex.delete(openTag);
      else lastOpenTagIndex.set(openTag, previous);
    }
  }

  function closeLatestOptionalElement(
    tagNames: string[],
    // Stryker disable next-line ArrayDeclaration: an unknown boundary name is never open.
    scopeBoundaries: string[] = [],
  ): void {
    let elementIndex = -1;
    let boundaryIndex = -1;

    for (const tagName of tagNames) {
      elementIndex = Math.max(elementIndex, openTagIndex(tagName));
    }
    for (const tagName of scopeBoundaries) {
      boundaryIndex = Math.max(boundaryIndex, openTagIndex(tagName));
    }

    if (elementIndex > boundaryIndex) closeStackFrom(elementIndex);
  }

  function repairTreeForStartTag(tagName: string): void {
    if (PARAGRAPH_CLOSING_START_PATTERN.test(tagName)) {
      closeLatestOptionalElement(["p"]);
    }

    if (HEADING_PATTERN.test(tagName)) {
      closeLatestOptionalElement(["h1", "h2", "h3", "h4", "h5", "h6"]);
    } else if (tagName === "li") {
      closeLatestOptionalElement(["li"], ["menu", "ol", "ul"]);
    } else if (tagName === "dt" || tagName === "dd") {
      closeLatestOptionalElement(["dt", "dd"], ["dl"]);
    } else if (/^(tbody|tfoot|thead)$/.test(tagName)) {
      closeLatestOptionalElement(["tbody", "tfoot", "thead"], ["table"]);
    } else if (tagName === "tr") {
      closeLatestOptionalElement(["tr"], ["table", "tbody", "tfoot", "thead"]);
    } else if (tagName === "td" || tagName === "th") {
      closeLatestOptionalElement(["td", "th"], ["tr"]);
    }
  }

  return {
    skipElement(name) {
      return shouldSkipElementContent(name) && !VOID_ELEMENTS.has(name);
    },

    text(value) {
      output.push(serializeText(value));
    },

    startTag(tagName, attrs, selfClosing) {
      if (!policy.allowedTags.has(tagName)) return;
      repairTreeForStartTag(tagName);
      const attrsStr = serializeAttributes(attrs, tagName, policy);

      if (VOID_ELEMENTS.has(tagName)) {
        output.push(`<${tagName}${attrsStr} />`);
        return;
      }

      // A self-closing non-void token also creates a pair in the output.
      // Apply the same depth limit when that pair is read a second time.
      checkElementDepth(stack.length + 1);
      output.push(`<${tagName}${attrsStr}>`);
      if (selfClosing) {
        output.push(`</${tagName}>`);
      } else {
        pushOpenTag(tagName);
      }
    },

    endTag(tagName) {
      // HTML treats a stray </br> as a line break without attributes.
      if (tagName === "br" && policy.allowedTags.has(tagName)) {
        output.push("<br />");
        return;
      }
      const index = openTagIndex(tagName);
      if (index >= 0) closeStackFrom(index);
    },

    finish() {
      closeStackFrom(0);
      return output.join("");
    },
  };
}
