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
const HEAD_BEFORE_LAST = /(?<!\w)\d{4}[ -]\d{4}[ -]\d{4}[ -]$/;
const GROUP = /^\d{4}$/;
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
  const head = HEAD_BEFORE_LAST.exec(text.slice(Math.max(0, start - 17), start));
  return head !== null && cardDigits((head[0] + last).replace(/[ -]/g, ""));
}

/**
 * Where a local part that starts at `start` really starts: after a card's last group and the dot after
 * it (`<card>.lee@…` reads `lee`), so the card pass reads the card whole. `start` otherwise.
 */
export function localStartAfterCard(text: string, start: number): number {
  return text[start + 4] === "." && closesCardAt(text, start) ? start + 5 : start;
}

/** True when a saved value matched at [start, end) cuts a grouped card at either edge. */
export function cutsCard(text: string, start: number, end: number): boolean {
  return opensCardAt(text, end) || closesCardAt(text, start);
}
