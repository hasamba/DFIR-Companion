import { luhnValid } from "./anonChecksums.js";
import { opensCardAt } from "./anonCardEdges.js";
import { OPENED_NUMBER, OPENS_NUMBER } from "./anonPhoneShape.js";

// The card, phone and national-id detectors of the anonymizer. Moved out of anonymize.ts so the
// glued-remnant pass (anonGluedSecret.ts, #3028) can stop at the same matches. The glued card and
// IPv4 readers (#3058) live here too, to keep anonymize.ts under its size limit.

// A detector, not a validator: matches only real card GROUPINGS, plus a bare contiguous run.
// Separators are permitted ONLY at genuine group boundaries — NOT between every digit (an
// earlier version of this pattern allowed a separator after each digit, so two unrelated bare
// numbers sitting next to each other in ordinary forensic text — a PID and a port, an offset
// and a byte count — got silently concatenated into one candidate before the prefix/Luhn
// filters ever ran, e.g. "30001 35174909" -> digits "3000135174909" -> passes both filters).
// Requiring the separator to land on a real 4-4-4-4 / 4-6-5 / 4-4-4-4-3 boundary means two
// adjacent-but-unrelated numbers essentially never happen to have exactly those group widths.
//
// Longest/most-specific alternative FIRST: JS regex alternation is first-match, not
// longest-match, so the 19-digit 4-4-4-4-3 grouping must be tried before the 16-digit 4-4-4-4
// grouping — otherwise a real 19-digit card would match only its first 16 digits (the engine
// finds \b right after the 4th group, since the following char is a separator), leaving the
// trailing "-123" unmasked in cleartext.
export const CARD_RE =
  /\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{3}\b|\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}\b|\b\d{4}[ -]\d{6}[ -]\d{5}\b|\b\d{13,19}\b/g;

// Three NARROW patterns (the "+" number shapes are in anonPhoneShape.ts). A bare run of ten digits is deliberately NOT matched — forensic text is
// full of PIDs, ports, offsets and sequence numbers, and a generic rule would shred it. Every
// pattern demands either a leading + or explicit separators.
//
// The negative lookbehind on PHONE_E164 keeps it off a "+" that CONTINUES a token rather than
// starting a number: module+offset notation in crash dumps/stack traces (kernel32.dll+1245184)
// and SemVer build metadata (1.0.0+20130313144700 — the SemVer spec's own example) both glue a
// bare "+<digits>" suffix directly onto a preceding identifier. A genuine E.164 number is never
// preceded by a letter, digit, dot, underscore or dash — it follows whitespace, line start, or
// punctuation such as a label colon ("Tel:+972...") — so those are the only characters excluded.
export const PHONE_E164 = new RegExp(String.raw`${OPENS_NUMBER}${OPENED_NUMBER}`, "g");
// The phone pass runs last, when an address, account or host before a glued "+<number>" is already a
// token ending in a digit, which the guard above refuses (#3075). After an identity, custom or IP token
// (#3079), or an address left in clear (its category off), the "+" starts a phone number. So it does after
// such a token with a port (`ANON_IP_1:443`, `[ANON_IP_1]:443`), a bracketed IPv6 with a port, or a raw
// dotted quad, with or without a port, that the policy leaves in clear (#3094): a four-part dotted quad
// is read as an address, while a three-part version (`1.0.0+<build>`) keeps the guard. Only the phone pass
// uses `glued`; raw-text readers, and the value passes over a profile name (the name's user token
// already hides such a number, and carving it would show the separators), keep PHONE_E164. The "+"
// is checked first and the lookbehinds are bounded, so a long run is never rescanned at every index.
// A second run after the IL/NANP patterns reads a number glued after their phone token (review).
const OCTET = String.raw`(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)`;
const PORT = String.raw`(?::\d{1,5})?`;
const GLUED_BEFORE = [
  String.raw`ANON_(?:EMAIL|USER|DOMAIN|HOST|PERSON|OTHER|PHONE|IP|EXTIP)_\d{1,9}\]?${PORT}`,
  // A raw dotted quad: not part of a longer dotted run (`1.2.3.4.5`).
  String.raw`(?<![\d.])(?:${OCTET}\.){3}${OCTET}${PORT}`,
  // A raw bracketed IPv6 with a port; the colon inside keeps `arr[10]:10` out.
  String.raw`\[(?=[0-9A-Fa-f.]*:)[0-9A-Fa-f:.]{2,45}\]:\d{1,5}`,
  String.raw`@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}`,
].join("|");
export const E164 = {
  glued: new RegExp(
    String.raw`(?=\+\d|%2[Bb]\d)(?:${OPENS_NUMBER}|(?<=${GLUED_BEFORE}))${OPENED_NUMBER}`,
    "g",
  ),
  plain: PHONE_E164,
};
export const PHONE_IL = /\b0(?:5\d|[2-46-9])-?\d{7}\b/g;
export const PHONE_NANP = /\(?\b\d{3}\)?[-. ]\d{3}[-. ]\d{4}\b/g;
// The phone pass's IL/NANP readings: a number may also end right before the token of a glued E.164
// number, which took the boundary the plain patterns need (review).
const beforePhone = (re: RegExp) =>
  new RegExp(re.source.replace(/\\b$/, String.raw`(?:\b|(?=ANON_PHONE_\d))`), "g");
export const BEFORE_PHONE = { il: beforePhone(PHONE_IL), nanp: beforePhone(PHONE_NANP) };

// Exactly nine digits, not adjacent to another digit, a dot, a dash, or an underscore. The
// lookarounds keep this out of longer runs (byte counts, ten-digit unix seconds), dotted version
// strings, AND snake_case identifiers — session_id_123456782, txn_123456782_archived and similar
// underscore-glued session/request/ticket/backup IDs are routine in forensic text, so `_` is
// excluded on BOTH sides for the same reason as `.`/`-`: a systematic false-positive source, not
// a random one. The exclusion is symmetric because an identifier scheme that glues an ID onto a
// preceding label with `_` is just as likely to glue a trailing qualifier on with `_` the same way.
export const NATID_RE = /(?<![\d._-])\d{9}(?![\d._-])/g;

// A card number: a plausible issuer prefix AND Luhn. Two independent filters keep this out of trouble
// in forensic text (hashes are hexadecimal). No length check: every CARD_RE alternative already
// guarantees 13–19 digits once separators are stripped, so one could never fail.
export function isCardNumber(m: string): boolean {
  const digits = m.replace(/[ -]/g, "");
  return /^[3-6]/.test(digits) && luhnValid(digits); // Amex 3, Visa 4, Mastercard 5, Discover 6
}

// A 4-4-4-4 card with one to three digits glued on either end (#3058): CARD_RE's `\b` failed on the
// glued side, so the whole number went out in clear. Only the grouped shape: in a bare run of
// digits any 16-digit window would be tried, and long decimals (FILETIMEs) would be read as cards.
// Never from inside a token's number (an alias spliced before a digit, #3078).
const GLUED_CARD_RE =
  /(?<!\d|ANON_[A-Z]+_)(?:\d{5,7}(?:[ -]\d{4}){2}[ -]\d{4,7}|\d{4}(?:[ -]\d{4}){2}[ -]\d{5,7})(?!\d)/g;
/** The 16-digit card a GLUED_CARD_RE match is read as: the four groups cut to four digits. */
function gluedCardCore(m: string): string {
  const groups = m.split(/[ -]/);
  const last = groups.length - 1;
  return groups.map((g, i) => (i === 0 ? g.slice(-4) : i === last ? g.slice(0, 4) : g)).join("");
}

// An IPv4 address whose last part is not an octet: digits glued on (4+ digits) or one digit too
// many (over 255) (#3058). IPV4_RE's `\b` and the octet check left it in clear.
const GLUED_IPV4_RE = /\b(?:\d{1,3}\.){3}(?:\d{4,}|25[6-9]|2[6-9]\d|[3-9]\d\d)\b/g;
// The same reading only where a dotted run starts: one in the middle of a run is the whole run's (#3073).
const GLUED_IPV4_START = new RegExp(`(?<!\\d\\.)${GLUED_IPV4_RE.source}`, "g");
/** The address a GLUED_IPV4_RE match is read as: its last part cut to its longest octet. A public
 * one is masked only under public masking, where a four-part version can read as one (#3062). */
function gluedIpv4Head(m: string): string {
  const cut = m.lastIndexOf(".") + 1;
  const last = m.slice(cut);
  return m.slice(0, cut) + last.slice(0, Number(last.slice(0, 3)) <= 255 ? 3 : 2);
}

/** A card shape: its group widths (separators stripped) and the issuer prefixes it accepts. */
export interface CardShape {
  readonly widths: readonly number[];
  readonly prefix: RegExp;
}
const ANY_ISSUER = /^[3-6]/;
export const C19: CardShape = { widths: [4, 4, 4, 4, 3], prefix: ANY_ISSUER };
export const C16: CardShape = { widths: [4, 4, 4, 4], prefix: ANY_ISSUER };
export const AMEX: CardShape = { widths: [4, 6, 5], prefix: /^3[47]/ };
export const cardOk = (digits: string, shape: CardShape) => shape.prefix.test(digits) && luhnValid(digits);
/** Whether a grouped match with digits glued on one end holds a card of `shape`. */
function gluedCore(m: string, shape: CardShape): boolean {
  const groups = m.split(/[ -]/);
  const last = groups.length - 1;
  const w = shape.widths;
  return cardOk(
    groups.map((g, i) => (i === 0 ? g.slice(-w[0]) : i === last ? g.slice(0, w[last]) : g)).join(""),
    shape,
  );
}
// Amex and 19-digit groupings with one to three digits glued on either end (#3062). They run before
// CARD_RE, whose 4-4-4-4 alternative would take the first sixteen digits and leave the rest in clear.
// Grouped shapes only, as GLUED_CARD_RE: a bare long run is never cut into a card window. Nor is a
// window of a longer column of number groups (event IDs, ports, years): no group may sit on either side.
const GLUED_LONG: ReadonlyArray<readonly [RegExp, CardShape]> = [
  [/(?<!\d|\d[ -]|ANON_[A-Z]+_)\d{4}(?:[ -]\d{4}){3}[ -]\d{4,6}(?!\d|[ -]\d)/g, C19],
  [/(?<!\d|\d[ -]|ANON_[A-Z]+_)\d{5,7}(?:[ -]\d{4}){3}[ -]\d{3}(?!\d|[ -]\d)/g, C19],
  [/(?<!\d|\d[ -]|ANON_[A-Z]+_)\d{4}[ -]\d{6}[ -]\d{6,8}(?!\d|[ -]\d)/g, AMEX],
  [/(?<!\d|\d[ -]|ANON_[A-Z]+_)\d{5,7}[ -]\d{6}[ -]\d{5}(?!\d|[ -]\d)/g, AMEX],
];

/** Replace each match `fn` accepts; a rejected match is tried again one character later. */
export function replaceEach(text: string, re: RegExp, fn: (m: RegExpExecArray) => string | null): string {
  let out = "";
  let at = 0;
  re.lastIndex = 0;
  for (let m = re.exec(text); m; m = re.exec(text)) {
    const r = fn(m);
    if (r === null) {
      re.lastIndex = m.index + 1;
      continue;
    }
    out += text.slice(at, m.index) + r;
    at = re.lastIndex = m.index + m[0].length;
  }
  return out + text.slice(at);
}

/** Mint each card with `mint`: the glued Amex/19-digit shapes, the plain shapes (CARD_RE), then the
 * glued 4-4-4-4 shape. A card glued to an address is anonGluedPairs.ts's (#3062). */
export function replaceCards(text: string, mint: (m: string) => string): string {
  let out = text;
  for (const [re, shape] of GLUED_LONG)
    out = replaceEach(out, re, (m) => (gluedCore(m[0], shape) ? mint(m[0]) : null));
  return readCardsAsBefore(out, mint);
}

/** The card readings #3058 had (CARD_RE, then the glued 4-4-4-4 shape), with `mint`. */
export function readCardsAsBefore(text: string, mint: (m: string) => string): string {
  const out = replaceEach(text, CARD_RE, (m) => readCardAt(m, mint));
  const glued = out.replace(GLUED_CARD_RE, (m) => (isCardNumber(gluedCardCore(m)) ? mint(m) : m));
  return replaceEach(glued, WORD_GLUED_CARD_RE, (m) => (wordGlued(m) ? readCardAt(m, mint) : null));
}

// A grouped card glued to a word or an underscore on either side (`svc<card>`, `<card>_svc`, #3108):
// CARD_RE's \b failed there, so the whole card went out in clear. Only the grouped shapes, read by
// readCardAt (the column rule and the 19-to-16 fallback hold). A word after a dash continues an
// identifier (a GUID's last part), and a token's own number is never read.
const WORD_GLUED_CARD_RE =
  /(?<!\d|ANON_[A-Z]+_)(?:\d{4}(?:[ -]\d{4}){3}[ -]\d{3}|\d{4}(?:[ -]\d{4}){3}|\d{4}[ -]\d{6}[ -]\d{5})(?!\d|-\w)/g;
const WORD_CHAR = /[A-Za-z_]/;
const wordGlued = (m: RegExpExecArray) =>
  WORD_CHAR.test(m.input[m.index - 1] ?? "") ||
  (m.input[m.index - 1] !== "-" && WORD_CHAR.test(m.input[m.index + m[0].length] ?? ""));

// A rejected CARD_RE window is tried again one character later (#3092): `String.replace` resumed after
// it, so a window that started at a number group in front (`555 0123 <card>`) hid the real card. A
// failed 4-4-4-4-3 grouping is read again as 4-4-4-4 at the same place. A window stays rejected inside
// a column of 4-digit groups (event IDs, ports, years): six or more groups in a row, whichever window of
// it is read (#3108, the owner's decision). Accepted cost: a card with two bare groups on one side
// (`<card> 2024 1999`) stays in clear. Four- and five-group rows keep the card reading. A card window
// with a second card window right before or after it is never a column: two cards side by side (the
// owner's call on #3108) are both masked.
const C19_GROUPED = /^\d{4}(?:[ -]\d{4}){3}[ -]\d{3}$/;
const C16_GROUPED = /^\d{4}(?:[ -]\d{4}){3}$/;
const GROUPS_BEFORE = [/(?<!\d)\d{4}[ -]$/, /(?<!\d)(?:\d{4}[ -]){2}$/];
const GROUPS_AFTER = [/^[ -]\d{4}(?!\d)/, /^(?:[ -]\d{4}){2}(?!\d)/];
const CARD_BEFORE = /(?<!\d)(\d{4}(?:[ -]\d{4}){3})[ -]$/;
const CARD_AFTER = /^[ -](\d{4}(?:[ -]\d{4}){3})(?!\d)/;
const isCardWindow = (hit: RegExpExecArray | null) => hit !== null && isCardNumber(hit[1]);
function readCardAt(m: RegExpExecArray, mint: (m: string) => string): string | null {
  const end = m.index + m[0].length;
  const before = (n: 1 | 2) =>
    GROUPS_BEFORE[n - 1].test(m.input.slice(Math.max(0, m.index - 5 * n - 1), m.index));
  const after = (to: number, n: 1 | 2) => GROUPS_AFTER[n - 1].test(m.input.slice(to, to + 5 * n + 1));
  const besideCard = (to: number) =>
    isCardWindow(CARD_BEFORE.exec(m.input.slice(Math.max(0, m.index - 21), m.index))) ||
    isCardWindow(CARD_AFTER.exec(m.input.slice(to, to + 21)));
  const inColumn = (to: number) =>
    C16_GROUPED.test(m.input.slice(m.index, to)) &&
    ((before(1) && after(to, 1)) || before(2) || after(to, 2)) &&
    !besideCard(to);
  if (isCardNumber(m[0])) return inColumn(end) ? null : mint(m[0]);
  const c16 = m[0].slice(0, 19);
  if (!C19_GROUPED.test(m[0]) || !isCardNumber(c16) || inColumn(m.index + 19)) return null;
  return mint(c16) + m[0].slice(19);
}

/** How a glued IPv4 reader reads. `midRun`: also a reading in the middle of a dotted run, the last fallback
 * for what the passes before left (#3073). `cards` (the CARD category on): a last part of four digits
 * that opens a grouped card is the card's, which the card pass reads whole (#3092). */
export interface GluedIpv4Reading {
  readonly midRun?: boolean;
  readonly cards?: boolean;
  /** midRun: true when a dotted quad may start at text[at] right after a word (a spliced alias). */
  readonly quadFrom?: (text: string, at: number) => boolean;
}
type GluedMask = (head: string, run: string) => string;
const opensCard = (m: string, at: number, text: string) => opensCardAt(text, at + m.length);

/** Mint each glued IPv4 run whole with `mask(head, run)`, its head as gluedIpv4Head reads it. */
export function replaceGluedIpv4(
  text: string,
  mask: (head: string, run: string) => string,
  how: GluedIpv4Reading = {},
): string {
  if (how.midRun) return replaceMidRunGluedIpv4(text, mask, how);
  return text.replace(GLUED_IPV4_START, (m, at: number, w: string) =>
    how.cards && opensCard(m, at, w) ? m : mask(gluedIpv4Head(m), m),
  );
}

// A masked reading in the middle of a run, with a dotted quad right before it: the first glued reading
// used to read such a middle before the IPv4 pass, which then read the quad standing alone. The last
// fallback reads it after that pass, so the quad is masked with it (regression of #3073).
function replaceMidRunGluedIpv4(text: string, mask: GluedMask, how: GluedIpv4Reading): string {
  let out = "";
  let last = 0;
  for (const g of text.matchAll(GLUED_IPV4_RE)) {
    const [m, at] = [g[0], g.index];
    const read = how.cards && opensCard(m, at, text) ? m : mask(gluedIpv4Head(m), m);
    if (read === m) continue;
    const q = quadBefore(text, at, last, how.quadFrom);
    const quad = text.slice(q, at - 1);
    out += text.slice(last, q < 0 ? at : q) + (q < 0 ? "" : `${mask(quad, quad)}.`) + read;
    last = at + m.length;
  }
  return out + text.slice(last);
}

const QUAD_DOT = /^\d{1,3}(?:\.\d{1,3}){3}\.$/;
const QUAD_EDGE = /[\w.]/;
/** Where a dotted quad (and its dot) that ends at `at` starts, not before `last`, or -1 when none. It
 * may not continue a word or a dotted run, except right after a spliced token alias (`quadFrom`). */
function quadBefore(
  text: string,
  at: number,
  last: number,
  quadFrom?: (text: string, at: number) => boolean,
) {
  for (let s = Math.max(last, at - 16); s <= at - 8; s++) {
    if (!QUAD_DOT.test(text.slice(s, at))) continue;
    if (s === 0 || !QUAD_EDGE.test(text[s - 1]) || quadFrom?.(text, s)) return s;
  }
  return -1;
}

/** The glued IPv4 reading #3058 had: a public head only with five or more digits in its last part. */
export function readGluedIpv4AsBefore(
  text: string,
  internal: (ip: string) => boolean,
  mask: (head: string, run: string) => string,
  cards = false,
): string {
  return text.replace(GLUED_IPV4_RE, (m, at: number, w: string) => {
    const head = gluedIpv4Head(m);
    if (cards && opensCard(m, at, w)) return m;
    return internal(head) || m.length - m.lastIndexOf(".") > 5 ? mask(head, m) : m;
  });
}

// Encoded command-line blobs: the base64 after PowerShell -e/-ec/-enc/-EncodedCommand and inside
// FromBase64String('…') in one, doubled or JSON-escaped quotes (#3053). Tokenize ONLY the blob: the verb
// and flag stay visible as tradecraft signal, the payload never reaches the wire. `=` padding is outside.
// A cue may follow a number or a JSON `\n`; padding before a glued IPv4 stays out of the token (#3060).
// A long cue (-enc, -EncodedCommand) may also follow a letter, as after a glued domain; the short -e
// and -ec keep the word boundary, where a hyphenated word before a long token is plausible (#3095).
// `-` is a base64 character, so a blob stops before a glued long cue with its own 16+ character blob
// (`-enc <B1>-enc <B2>`): the second command gets its own token instead of going out in clear (#3110).
export const ENC_CMD_RE =
  /(?:(?<![A-Za-z])(?=-ec?\s)|(?=-enc(?:odedcommand)?\s)|(?<=(?<!\\)(?:\\\\)*\\[nrt]))(-(?:e|ec|enc|encodedcommand)\s+)((?:(?!-enc(?:odedcommand)?\s+[A-Za-z0-9+\/_-]{16})[A-Za-z0-9+\/_-]){16,})(={0,2})/gi;
export const FROM_B64_RE =
  /(FromBase64String\(\s*(?:''|""|\\"|["']))([A-Za-z0-9+\/_-]{16,}={0,2})(''|""|\\"|["'])/gi;
const IPV4_AT = /\d{1,3}(?:\.\d{1,3}){3}/y;

/** True when an IPv4 address starts at `at` in `text`. */
export function ipv4StartsAt(text: string, at: number): boolean {
  IPV4_AT.lastIndex = at;
  return IPV4_AT.test(text);
}
