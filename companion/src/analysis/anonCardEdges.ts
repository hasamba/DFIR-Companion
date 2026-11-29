import { luhnValid } from "./anonChecksums.js";

// Where another reading's edge falls inside a grouped card (#3092). A glued-IPv4 reading took a card's
// first group as an address's last part (`10.0.0.<card>`), and an e-mail or account reading took its
// last group as the start of a local part (`<card>.lee@…`): the card pass then saw only three groups
// and left them in clear. A value saved by such a call cut the card again on every later call. These
// predicates let each reading stop at the card, so the card pass reads it whole.
//
// The pattern, account, e-mail and custom-value readers all ask it, so it imports only the checksum.

const cardDigits = (d: string) => /^[3-6]/.test(d) && luhnValid(d); // as isCardNumber in anonPiiPatterns
// What a grouped card holds after its first group of four, and before its last group of four.
const REST_AFTER_FIRST = [
  /^[ -]\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{3}(?!\w|[ -]\d)/,
  /^[ -]\d{4}[ -]\d{4}[ -]\d{4}(?!\w)/,
  /^[ -]\d{6}[ -]\d{5}(?!\w|[ -]\d)/,
];
// A word or underscore may sit before the card (`svc<card>`), as the card pass reads it (#3108, #3117).
const HEAD_BEFORE_LAST = /(?<!\d|ANON_[A-Z]+_)\d{4}[ -]\d{4}[ -]\d{4}[ -]$/;
// The head and room for a minted token's `ANON_<CATEGORY>_` before it, so the lookbehind can see it.
const HEAD_SPAN = 32;
const GROUP = /^\d{4}$/;
const COLUMN_AFTER = /^(?:[ -]\d{4}){2}(?!\d)/;
const LETTER = /[A-Za-z]/;
const WORD = /\w/;

/** True when the four digits ending at `end` open a grouped card that passes the card check. */
export function opensCardAt(text: string, end: number): boolean {
  const first = text.slice(end - 4, end);
  // The card readers need a boundary before the card (CARD_RE's \b): `svc<group>` opens none.
  if (!GROUP.test(first) || WORD.test(text[end - 5] ?? "")) return false;
  const after = text.slice(end, end + 20);
  return REST_AFTER_FIRST.some((re) => {
    const rest = re.exec(after);
    return rest !== null && cardDigits((first + rest[0]).replace(/[ -]/g, ""));
  });
}

/** True when the four digits starting at `start` close a 4-4-4-4 card that passes the card check. */
export function closesCardAt(text: string, start: number): boolean {
  const last = text.slice(start, start + 4);
  if (!GROUP.test(last) || WORD.test(text[start + 4] ?? "")) return false; // as above, after the card
  const head = HEAD_BEFORE_LAST.exec(text.slice(Math.max(0, start - HEAD_SPAN), start));
  return head !== null && cardDigits((head[0] + last).replace(/[ -]/g, ""));
}

/**
 * Where a local part that starts at `start` really starts: after a card's last group and the dot after
 * it (`<card>.lee@…` reads `lee`), so the card pass reads the card whole. `start` otherwise.
 */
export function localStartAfterCard(text: string, start: number): number {
  if (text[start + 4] === "." && closesCardAt(text, start)) return start + 5;
  // A local part glued straight after the card (`<card>lee@…`, #3117) starts after its last group.
  const last = text.slice(start, start + 4);
  if (!GROUP.test(last) || !LETTER.test(text[start + 4] ?? "")) return start;
  const head = HEAD_BEFORE_LAST.exec(text.slice(Math.max(0, start - HEAD_SPAN), start));
  return head !== null && cardDigits((head[0] + last).replace(/[ -]/g, "")) ? start + 4 : start;
}

/**
 * Where a card opened by the last four digits of a value ending at `end` ends (a word may sit before
 * them, #3117), or `end` when none does. A digit before them opens none.
 */
export function cardEndAfter(text: string, end: number): number {
  const first = text.slice(end - 4, end);
  if (!GROUP.test(first) || /\d/.test(text[end - 5] ?? "")) return end;
  const after = text.slice(end, end + 20);
  for (const re of REST_AFTER_FIRST) {
    const rest = re.exec(after);
    if (!rest || !cardDigits((first + rest[0]).replace(/[ -]/g, ""))) continue;
    const to = end + rest[0].length;
    // Two more groups after it: a column of numbers (event IDs), as the card pass reads it (#3108).
    return COLUMN_AFTER.test(text.slice(to, to + 11)) ? end : to;
  }
  return end;
}

/** Each index where a local part glued straight after a card starts (`<card>lee`, as localStartAfterCard
 * cuts it): a saved user name there has no word boundary before it, yet the fresh readers mint it. */
export function cardCutStarts(text: string): number[] {
  const out: number[] = [];
  for (const m of text.matchAll(/\d{4}(?=[A-Za-z])/g))
    if (localStartAfterCard(text, m.index) === m.index + 4) out.push(m.index + 4);
  return out;
}

/** True when a saved value matched at [start, end) cuts a grouped card at either edge. */
export function cutsCard(text: string, start: number, end: number): boolean {
  // A stale value that runs on past a card's last group (`<last group>lee`, #3117) cuts it too.
  return opensCardAt(text, end) || closesCardAt(text, start) || localStartAfterCard(text, start) > start;
}
