import { isAppropriateEndTag } from "./rawText.js";

const enum ScriptState {
  Data,
  Escaped,
  DoubleEscaped,
}

/** Return the opening "<" of the end tag, or the input length at EOF. */
export function findScriptEnd(
  html: string,
  start: number,
  lastStartTag: string,
): number {
  // Only these markers can change how script data ends. Consume just the
  // "<" of "<!--" so the two dashes can also end the escape in "<!-->".
  const markers = /<|-->/g;
  markers.lastIndex = start;
  let state = ScriptState.Data;
  let marker: RegExpExecArray | null;
  while ((marker = markers.exec(html)) !== null) {
    const next = markers.lastIndex;
    if (marker[0] === "-->") {
      state = ScriptState.Data;
    } else if (html[next] === "/") {
      // In double-escaped data, </script> only ends the inner escape.
      if (state === ScriptState.DoubleEscaped) {
        if (isAppropriateEndTag(html, next + 1, "script")) {
          state = ScriptState.Escaped;
        }
      } else if (isAppropriateEndTag(html, next + 1, lastStartTag)) {
        return marker.index;
      }
    } else if (state === ScriptState.Data && html.startsWith("!--", next)) {
      state = ScriptState.Escaped;
    } else if (
      state === ScriptState.Escaped &&
      isAppropriateEndTag(html, next, "script")
    ) {
      state = ScriptState.DoubleEscaped;
    }
  }
  return html.length;
}
