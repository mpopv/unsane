import { deepStrictEqual, strictEqual } from "node:assert";
import { readFileSync } from "node:fs";
import { JSDOM } from "jsdom";
import { sanitize } from "../../src/sanitizer/htmlSanitizer.js";
import { tokenize, type TextState } from "../../src/sanitizer/tokenizer.js";
import { decodeAttributeValue } from "../../src/utils/htmlEntities.js";

type Token =
  | ["Character", string]
  | ["StartTag", string, Record<string, string>, true?]
  | ["EndTag", string];

type SourceToken = Token | ["Comment" | "DOCTYPE", ...unknown[]];
type Row = [index: number, input: string, output: SourceToken[]];

interface Suite {
  file: string;
  total: number;
  cases: Row[];
  contexts: [...Row, states: TextState[], lastStartTag?: string][];
  xml: Row[];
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

export function actualTokens(
  input: string,
  state?: TextState,
  name?: string,
): Token[] {
  const tokens: Token[] = [];
  tokenize(
    input,
    {
      text(value) {
        appendText(tokens, value);
      },
      startTag(name, attributes, selfClosing) {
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
    },
    state,
    name,
  );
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
const tagName = /^[a-z][a-z0-9_]*$/;
const attributeName = /^[a-z0-9_:-]+$/;

function hasControl(value: string): boolean {
  return /\p{Cc}/u.test(value.replace(/[\t\n\f\r]/g, ""));
}

function compareFragments(input: string, tokens: Token[]) {
  const tags = new Set<string>();
  const attributes = new Set<string>();
  let html = "";
  let removal: "tag" | "attribute" | "plaintext" | undefined;
  for (const token of tokens) {
    const [type, value] = token;
    if (type === "Character") {
      html += escape(value);
      continue;
    }
    if (value === "plaintext") {
      removal = "plaintext";
      break;
    }
    if (!tagName.test(value)) {
      removal = "tag";
      continue;
    }
    tags.add(value);
    if (token[0] === "StartTag") {
      html += `<${value}`;
      for (const [key, text] of Object.entries(token[2])) {
        if (!attributeName.test(key)) {
          removal = "attribute";
          continue;
        }
        attributes.add(key);
        html += ` ${key}="${escape(text)}"`;
      }
      html += ">";
    } else {
      html += `</${value}>`;
    }
  }

  // The expected fragment contains only names the public policy can accept.
  // Never serialize arbitrary upstream names into markup.
  reference.innerHTML = html;
  sanitized.innerHTML = tags.size
    ? sanitize(input, {
        allowedTags: [...tags],
        allowedAttributes: { "*": [...attributes] },
      })
    : sanitize(input);
  if (removal) {
    strictEqual(
      reference.isEqualNode(sanitized),
      true,
      `Unexpected filtered DOM for ${JSON.stringify(input)}`,
    );
    // Read the original names with the HTML parser. Some of them are invalid
    // arguments for createElement() and setAttribute().
    reference.innerHTML = input;
    strictEqual(reference.isEqualNode(sanitized), false);
    return removal;
  }
  if (reference.isEqualNode(sanitized)) return;
  const [token] = tokens;
  if (tokens.length === 1 && token[0] === "Character" && hasControl(token[1]))
    return "text";
  if (tokens.length === 1 && token[0] === "StartTag" && hasControl(input))
    return input.includes("\0") ? "nul" : "other";
  throw new Error(`Unclassified DOM difference for ${JSON.stringify(input)}`);
}

export function compareSuite(suite: Suite) {
  const { file, total, cases, contexts, xml } = suite;
  const counts = {
    file,
    total,
    data: cases.length,
    contexts: 0,
    xml: xml.length,
    omitted: 0,
    domDifferences: 0,
  };
  const policy = {
    tag: 0,
    attribute: 0,
    plaintext: 0,
    text: 0,
    nul: 0,
    other: 0,
  };
  const differences: Record<string, string> = {};
  const records = new Set<number>();
  for (const [index, input, output] of cases) {
    records.add(index);
    const expected = expectedTokens(output);
    if (output.length && !expected.length) counts.omitted++;
    deepStrictEqual(
      actualTokens(input),
      expected,
      `${file}:${index} Data state`,
    );
    const reason = compareFragments(input, expected);
    if (reason) {
      counts.domDifferences++;
      policy[reason]++;
      differences[`dom-${index}`] = sanitized.innerHTML;
    }
  }
  for (const [index, input, output, states, name] of contexts) {
    records.add(index);
    const expected = expectedTokens(output);
    for (const state of states) {
      deepStrictEqual(
        actualTokens(input, state, name),
        expected,
        `${file}:${index} ${state}`,
      );
      counts.contexts++;
    }
  }
  for (const [index] of xml) records.add(index);
  strictEqual(records.size, total, `Missing records in ${file}`);
  return { counts, policy, differences };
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
