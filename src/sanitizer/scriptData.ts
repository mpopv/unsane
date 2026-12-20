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
  let state = ScriptState.Data;
  for (let position = start; position < html.length; position++) {
    // Script data has its own escape rules. "--!>" can end a comment,
    // but only "-->" returns escaped script data to the data state.
    if (html[position] === "-" && html.startsWith("-->", position)) {
      state = ScriptState.Data;
      position += 2;
      continue;
    }
    if (html[position] !== "<") continue;
    const next = position + 1;
    if (html[next] === "/") {
      // In double-escaped data, </script> only ends the inner escape.
      if (state === ScriptState.DoubleEscaped) {
        if (isAppropriateEndTag(html, next + 1, "script")) {
          state = ScriptState.Escaped;
        }
      } else if (isAppropriateEndTag(html, next + 1, lastStartTag)) {
        return position;
      }
    } else if (state === ScriptState.Data && html.startsWith("!--", next)) {
      // Keep the dashes available for an immediate exit in "<!-->".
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
