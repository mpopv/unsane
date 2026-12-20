import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { JSDOM } from "jsdom";
import { sanitize } from "../../src/sanitizer/htmlSanitizer.js";
import { tokenize } from "../../src/sanitizer/tokenizer.js";
import { decode, decodeAttributeValue } from "../../src/utils/htmlEntities.js";

type Token =
  | ["Character", string]
  | ["StartTag", string, Record<string, string>, true?]
  | ["EndTag", string];

type SourceToken = Token | ["Comment" | "DOCTYPE", ...unknown[]];

interface Suite {
  file: string;
  total: number;
  cases: [index: number, input: string, output: SourceToken[]][];
}

export const { suites }: { suites: Suite[] } = JSON.parse(
  readFileSync(new URL("./html5lib-applicable.json", import.meta.url), "utf8"),
);

function appendText(tokens: Token[], value: string): void {
  const last = tokens[tokens.length - 1];
  if (last?.[0] === "Character") last[1] += value;
  else tokens.push(["Character", value]);
}

function expectedTokens(output: SourceToken[]): Token[] {
  const tokens: Token[] = [];
  for (const token of output) {
    if (token[0] === "Character") appendText(tokens, token[1]);
    else if (token[0] === "StartTag" || token[0] === "EndTag")
      tokens.push(token);
  }
  return tokens;
}

function actualTokens(input: string): Token[] {
  const tokens: Token[] = [];
  tokenize(input, {
    text(raw) {
      appendText(tokens, decode(raw.replace(/\r\n?/g, "\n")));
    },
    startTag(name, attributes, selfClosing) {
      // Attribute values still contain character references at this stage.
      // html5lib expects decoded values and the first occurrence of each name.
      const values: Record<string, string> = Object.create(null);
      for (const [key, raw] of attributes) {
        values[key] ??= decodeAttributeValue(raw);
      }
      const token: Token = ["StartTag", name, { ...values }];
      if (selfClosing) token[3] = true;
      tokens.push(token);
    },
    endTag(name) {
      tokens.push(["EndTag", name]);
    },
  });
  return tokens;
}

// Escape the reference independently. A literal CR would become LF on parsing.
function escape(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/"/g, "&quot;")
    .replace(/\r/g, "&#13;");
}

const { document } = new JSDOM("").window;
const reference = document.createElement("div");
const sanitized = document.createElement("div");

function compareFragments(
  input: string,
  tokens: Token[],
): "excluded" | "match" | "difference" {
  const tags = new Set<string>();
  const attributes = new Set<string>();
  let html = "";
  for (const token of tokens) {
    const [type, value] = token;
    if (type === "Character") {
      html += escape(value);
      continue;
    }
    if (value === "plaintext" || !/^[a-z][a-z0-9_]*$/.test(value))
      return "excluded";
    tags.add(value);
    if (token[0] === "StartTag") {
      html += `<${value}`;
      for (const [key, text] of Object.entries(token[2])) {
        if (!/^[a-z0-9_:-]+$/.test(key)) return "excluded";
        attributes.add(key);
        html += ` ${key}="${escape(text)}"`;
      }
      html += ">";
    } else {
      html += `</${value}>`;
    }
  }
  reference.innerHTML = html;
  sanitized.innerHTML = tags.size
    ? sanitize(input, {
        allowedTags: [...tags],
        allowedAttributes: { "*": [...attributes] },
      })
    : sanitize(input);
  return reference.isEqualNode(sanitized) ? "match" : "difference";
}

export function compareSuite(suite: Suite) {
  const { file, total, cases } = suite;
  const counts = {
    file,
    total,
    data: cases.length,
    omitted: 0,
    tokenDifferences: 0,
    excluded: 0,
    domDifferences: 0,
  };
  const differences: Record<string, Token[] | string> = {};
  for (const [index, input, output] of cases) {
    const expected = expectedTokens(output);
    const actual = actualTokens(input);
    if (output.length && !expected.length) counts.omitted++;
    if (!isDeepStrictEqual(expected, actual)) {
      counts.tokenDifferences++;
      differences[`tokens-${index}`] = actual;
    }
    const result = compareFragments(input, expected);
    if (result === "excluded") counts.excluded++;
    if (result === "difference") {
      counts.domDifferences++;
      differences[`dom-${index}`] = sanitized.innerHTML;
    }
  }
  return { counts, differences };
}

export const expectations: Record<
  string,
  ReturnType<typeof compareSuite>
> = JSON.parse(
  readFileSync(
    new URL("./html5lib-expectations.json", import.meta.url),
    "utf8",
  ),
);
