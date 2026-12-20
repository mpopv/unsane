const MAX_ATTRIBUTES = 256;
const MAX_OPEN_ELEMENTS = 1_024;

/** Distinguish a parser limit from an unexpected runtime failure. */
export class ParserLimitError extends RangeError {}

export function checkAttributeCount(count: number): void {
  if (count > MAX_ATTRIBUTES) {
    throw new ParserLimitError(
      `Too many attributes (limit ${MAX_ATTRIBUTES}).`,
    );
  }
}

export function checkElementDepth(depth: number): void {
  if (depth > MAX_OPEN_ELEMENTS) {
    throw new ParserLimitError(
      `Too many open elements (limit ${MAX_OPEN_ELEMENTS}).`,
    );
  }
}
