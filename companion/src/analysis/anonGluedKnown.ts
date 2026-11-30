import type { AnonTokenCategory } from "./anonymize.js";
import { exactValueRegExp, UNICODE_WORD } from "./anonPatterns.js";
import { MAX_LITERAL } from "./anonChunkedMatch.js";
import { escapeRegExp } from "./regexEscape.js";
import { EMAIL_RE, GLUED_EMAIL_RE, GLUED_TAIL_SOURCE } from "./anonAtScan.js";

// #3093: a known internal domain or host with digits glued after it (`srv01.<domain>5550100123`, a log
// field run into the next value) went out in clear: the exact-value matcher refuses any digit after a
// value, which is right for a user name (`bob` is not `bob1`) but not for a value that ends in a
// letters-only TLD. A TLD never holds a digit, so the digits are not part of it, as for a glued address
// (#3050). Such a DOMAIN or HOST value may end before a number GLUED_EMAIL_RE reads after a TLD; a
// number that goes on into another label (`<domain>5.other.example`) or a word keeps the strict guard.

const GLUED_CATEGORIES: ReadonlySet<AnonTokenCategory> = new Set(["DOMAIN", "HOST"]);
const LETTERS_TLD = /\.[A-Za-z]{2,}$/;
const DIGIT = /[0-9]/;
// #3116: a known domain or host may also end before a glued ISO date (optional time), a glued dotted quad
// (further dotted numbers come along, as #3078) or "_" (never part of a TLD, as GLUED_EMAIL_RE). A date or
// quad that goes on into a label (`.x`, `-a`) keeps the strict guard, as `<domain>5.other.example` does.
const LEAD_WORD = String.raw`\p{L}\p{N}`;
const EXTRA_TAIL = String.raw`\d{4}-\d\d-\d\d(?:T\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?)?(?![A-Za-z0-9%+@]|[.-][A-Za-z0-9])|\d{1,3}(?:\.\d{1,3}){3}(?:\.\d+)*(?![A-Za-z0-9_%+@]|[.-][A-Za-z0-9])|_`;

/** The matcher of a known or saved value: exactValueRegExp, or for a domain or host with a letters-only
 * TLD the same match that may also end before a glued number (#3093), date, dotted quad or `_` (#3116). */
export function knownValueRegExp(
  value: string,
  category: AnonTokenCategory,
): ReturnType<typeof exactValueRegExp> {
  if (!GLUED_CATEGORIES.has(category) || !LETTERS_TLD.test(value) || value.length > MAX_LITERAL)
    return exactValueRegExp(value);
  const tail = `(?:(?![${UNICODE_WORD}])|(?=${GLUED_TAIL_SOURCE}|${EXTRA_TAIL}))`;
  // #3127: a "_" before the value is a separator too (PingCastle `ad_hc_<domain>.xml`, `<HOST>_<domain>.zip`):
  // no hostname label holds one. A letter or digit still blocks it (`big<domain>` is not `<domain>`).
  return new RegExp(`(?<![${LEAD_WORD}])${escapeRegExp(value)}${tail}`, "giu");
}

// #3100: a call before the fix saved the cut reading of an address with a 3+ label domain and a glued
// number (`<user>@<sub>.<name>` of `<user>@<sub>.<name>.<tld>5`) as EMAIL; minted first on every later
// call, it cut the address again and left the last label and the number in clear. A saved address is
// read as long as the e-mail patterns read it from the same start, in both EMAIL states.
const ADDRESS_READERS = [EMAIL_RE, GLUED_EMAIL_RE].map((r) => new RegExp(r.source, "y"));

/** The end of a saved EMAIL value matched at text[start, end): the end of the longest e-mail reading
 * from `start` when that is longer, else `end`. One sticky attempt per reader: linear. */
export function savedAddressEnd(
  text: string,
  start: number,
  end: number,
  category: AnonTokenCategory,
): number {
  if (category !== "EMAIL") return end;
  let out = end;
  const from = text[start] === "+" ? start + 1 : start; // a phone-style local part's "+" (#3101)
  for (const r of ADDRESS_READERS) {
    r.lastIndex = from;
    if (r.test(text)) out = Math.max(out, r.lastIndex);
  }
  return out;
}

const DOMAIN_CH = /[A-Za-z0-9.-]/;
const INTO_LABEL = new RegExp(`(?:${GLUED_TAIL_SOURCE})[.-][A-Za-z0-9]`, "y");

/** #3127: a saved domain or host at text[start, end) that ends before a glued number going on into a label
 * (`<value>555-010-0123.<label>`), inside an address's domain (an "@" before it, past domain characters
 * only): the e-mail pass reads that longer domain whole, so with EMAIL on the value yields to it. The walk
 * never reaches back past `floor` (the previous match): there it answers `carry`. Linear. */
export function yieldsToAddress(
  text: string,
  start: number,
  end: number,
  floor: number,
  carry: boolean,
): boolean {
  INTO_LABEL.lastIndex = end;
  if (!INTO_LABEL.test(text)) return false;
  let r = start;
  while (r > floor && DOMAIN_CH.test(text[r - 1])) r--;
  return r > floor ? text[r - 1] === "@" : carry;
}

/** A splice of text[at, end) as `result` (a token), before a glued digit (#3079 TokenEnds.gap). */
export type GluedSplice = (result: string, value: string, at: number, end: number, text: string) => string;

/**
 * `result` as spliced for text[at, end): before a digit it goes through `gap`, so the number reads as
 * standalone text to every later pass (the phone, card and national-ID passes mint it on its own) and
 * the token gets its delimiter at the end of the call. Anywhere else it is `result`.
 */
export function spliceBeforeDigit(
  gap: GluedSplice | undefined,
  result: string,
  value: string,
  at: number,
  end: number,
  text: string,
): string {
  return gap && result !== value && DIGIT.test(text[end] ?? "") ? gap(result, value, at, end, text) : result;
}
