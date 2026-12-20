const SKIPPED_CONTENT = new Set(
  "base embed iframe link math meta noembed noframes noscript object plaintext script style svg template textarea title xmp".split(
    " ",
  ),
);

export const TAG_NAME_DELIMITER = /[ \t\n\f\r/>]/;

/** HTML names ignore the case of ASCII letters only. */
export function asciiLowercase(value: string): string {
  if (!/[A-Z]/.test(value)) return value;
  return value.replace(/[A-Z]+/g, (letters) => letters.toLowerCase());
}

export function shouldSkipElementContent(tagName: string): boolean {
  return SKIPPED_CONTENT.has(tagName);
}

export function findTagEnd(html: string, position: number): number {
  const tagEnd = html.indexOf(">", position);
  return tagEnd === -1 ? html.length - 1 : tagEnd;
}

/** Find the end of a comment whose `<!--` opener has its `!` at `position`. */
export function findCommentEnd(html: string, position: number): number {
  const start = position + 3;
  if (html[start] === ">") return start;
  if (html.startsWith("->", start)) return start + 1;

  // A separate search for each ending can rescan the rest of the input
  // for every comment. Stop at the first ending of either form.
  const end = /--!?>/g;
  end.lastIndex = start;
  return end.test(html) ? end.lastIndex - 1 : html.length - 1;
}

export function findSkippedContentEnd(
  html: string,
  tagName: string,
  openTagEnd: number,
  tagStart: number,
): number {
  // Browsers never leave the PLAINTEXT state, so it swallows the rest.
  if (tagName === "plaintext") return html.length - 1;

  if (
    (tagName === "svg" || tagName === "math") &&
    html.slice(tagStart, openTagEnd).trimEnd().endsWith("/")
  ) {
    return openTagEnd;
  }

  let closeTagStart = html.indexOf("</", openTagEnd + 1);
  while (closeTagStart >= 0) {
    const nameStart = closeTagStart + 2;
    const candidate = html.slice(nameStart, nameStart + tagName.length);
    const boundary = html[nameStart + tagName.length];
    if (
      asciiLowercase(candidate) === tagName &&
      TAG_NAME_DELIMITER.test(boundary)
    ) {
      return findTagEnd(html, nameStart + tagName.length);
    }

    closeTagStart = html.indexOf("</", nameStart);
  }

  return html.length - 1;
}
