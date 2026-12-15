// The run of letters and digits that ends at `end` — what a DOMAIN\user match reads back to when its
// qualifier starts right after a non-ASCII letter (#3058). It gives exactly what
// `/[\p{L}\p{N}]+$/u.exec(text.slice(Math.max(0, end - 256), end))?.[0] ?? ""` gave, without copying
// a 256-character slice and running a regex over it for every match (#3619: on Windows-path text
// that cost more than the account pattern itself).
//
// The regex read the slice by code points, so the backward walk does too: a low surrogate with its
// high surrogate inside the window is one code point; a surrogate without its partner — including
// half of a pair the 256-unit window cut — is not a letter, and ends the run.

/** How far back the run is read, in UTF-16 units. */
export const WORD_RUN_MAX = 256;

const WORD_CHAR = /^[\p{L}\p{N}]$/u;

function isAsciiWordChar(c: number): boolean {
  return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
}

// The width (1 or 2 units) of the letter or digit that ends at `i`, or 0 when there is none.
function wordCharWidthBefore(text: string, i: number, floor: number): number {
  const c = text.charCodeAt(i - 1);
  if (c < 0x80) return isAsciiWordChar(c) ? 1 : 0;
  if (c >= 0xdc00 && c <= 0xdfff && i - 2 >= floor) {
    const hi = text.charCodeAt(i - 2);
    if (hi >= 0xd800 && hi <= 0xdbff) return WORD_CHAR.test(text.slice(i - 2, i)) ? 2 : 0;
  }
  return WORD_CHAR.test(text[i - 1]) ? 1 : 0;
}

/**
 * The letters and digits directly before `end`, read back at most WORD_RUN_MAX UTF-16 units and never
 * before `from` — as the regex read a slice that starts at `from` (the anonymizer's previous match, #3651).
 */
export function wordRunBefore(text: string, end: number, from = 0): string {
  const floor = Math.max(from, end - WORD_RUN_MAX);
  let i = end;
  while (i > floor) {
    const width = wordCharWidthBefore(text, i, floor);
    if (width === 0) break;
    i -= width;
  }
  return text.slice(i, end);
}
