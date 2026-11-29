import { replaceCards } from "./anonPiiPatterns.js";
import { replacePhones } from "./anonPhonePass.js";

/**
 * Whether a local part that starts at `from` starts inside a card or phone number the card or phone
 * pass reads whole (regression of #3076, #3093). The e-mail and account readers take the chain of
 * `<name>@` parts before an address into its token, and the seeded account reader takes a user name
 * before a saved domain. In `<card>@bob@<domain>` and `555 010 0123@<domain>…` the last group of the
 * number was read as such a part: the address token hid four digits and the rest of the number, cut
 * short, went out in clear. A part that starts inside such a number is left to the card and phone
 * passes, which read the number whole.
 *
 * Only the readers whose category is on count: with CARD or PHONE off the number stays in clear
 * anyway, and the address token still hides the digits it held before.
 */

/** The categories whose readers decide: the policy's CARD and PHONE switches. */
export type NumberReaders = Readonly<{ CARD: boolean; PHONE: boolean }>;

const NO_NAMES: ReadonlySet<string> = new Set();
const MARK = ""; // stands in for a number a pass reads, one per character
const REACH = 24; // the longest grouped card or phone shape is under 24 characters
const MORE = 40; // how far a window grows to reach the edge of a word
const WORD = /\w/;
const BEFORE = /[\d) \t/-]/; // what stands before a group inside a card or phone number

/** The window edge at `at`, moved out of a word so that no `\b` is made where there is none. */
function edge(text: string, at: number, step: -1 | 1): number {
  let p = Math.max(0, Math.min(text.length, at));
  for (let n = 0; n < MORE && WORD.test(text[step < 0 ? p - 1 : p] ?? ""); n++) p += step;
  return p;
}

export function startsInsideNumber(text: string, from: number, readers: NumberReaders | undefined): boolean {
  if (!readers || (!readers.CARD && !readers.PHONE)) return false;
  if (!/\d/.test(text[from] ?? "") || !BEFORE.test(text[from - 1] ?? "")) return false;
  const lo = edge(text, from - REACH, -1);
  const hi = edge(text, from + REACH, 1);
  const mark = (m: string) => MARK.repeat(m.length);
  let w = text.slice(lo, hi);
  if (readers.CARD) w = replaceCards(w, mark);
  if (readers.PHONE) w = replacePhones(w, mark, true, NO_NAMES);
  const i = from - lo;
  return w[i] === MARK && w[i - 1] === MARK;
}
