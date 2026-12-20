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

/** Compare an ASCII name and require a delimiter after it. */
export function isAppropriateEndTag(
  html: string,
  nameStart: number,
  name: string,
): boolean {
  const end = nameStart + name.length;
  return (
    TAG_NAME_DELIMITER.test(html.charAt(end)) &&
    asciiLowercase(html.slice(nameStart, end)) === name
  );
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

/** Return the first bracket of the terminator or the length at EOF. */
export function findCdataEnd(html: string, start: number): number {
  const end = html.indexOf("]]>", start);
  return end === -1 ? html.length : end;
}

/** RCDATA and RAWTEXT share the same end tag rules. */
export function findRawTextEnd(
  html: string,
  start: number,
  name: string,
): number {
  let position = html.indexOf("</", start);
  while (position >= 0) {
    if (isAppropriateEndTag(html, position + 2, name)) return position;
    position = html.indexOf("</", position + 2);
  }
  return html.length;
}
