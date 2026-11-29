// The account and e-mail patterns (UPN_ACCT in anonUsernames.ts, EMAIL_RE below) open with
// `\b` and a local part of [A-Za-z0-9._%+-] before an "@". A regex engine tries that opening at every
// word boundary and scans the whole run of local-part characters for an "@" each time, so a long run
// (a domain of `sk-` runs or dotted labels, a URL-encoded body, a dashed slug) took time quadratic in
// its length: minutes on a few hundred KB, on every masked call of the case (#3055).
//
// This runs the same regex only where it can match. A match's local part is the run directly before
// one "@" (an "@" is not a local-part character), and what follows the "@" does not depend on where
// the local part starts. So per "@" the leftmost start the regex itself would take is the first word
// boundary in that run (at least `minLocal` characters before the "@"), and ONE sticky attempt there
// decides the "@": if it fails, every later start in the run fails too. Each run and each domain is
// read once, so the scan is linear, and it returns exactly what `text.replace(re, fn)` returns.

import { UPN_ACCT } from "./anonUsernames.js";
import { localStartAfterCard } from "./anonCardEdges.js";
import { startsInsideNumber, type NumberReaders } from "./anonNumberLead.js";

// The e-mail pattern, and the same address with 1-3 digits glued after its TLD (`<user>@<domain>0|x`,
// a log field run into the next value) when the digits cannot go on into another local part or an "@"
// (#3050). A TLD never holds a digit, so the digits are not part of the domain.
export const EMAIL_RE =
  /\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)*[A-Za-z0-9-]+(?:\.[A-Za-z]{2,}|\.xn--[A-Za-z0-9-]+)\b/g;
//
// #3079: a longer number glued on is read too. A bare run of four or more digits keeps the strict
// guard; a run that starts a PII shape (PII_TAIL) may end before a separator. A number that starts a
// PII shape is spliced after the address token with a gap, not an alias, so the card, phone and
// national-ID passes read it as they read it standalone: an alias would hide it from them.
const PII_TAIL_SOURCE = String.raw`(?:\d{3}[-. ]\d{3}[-. ]\d{4}|0(?:5\d|[2-46-9])-?\d{7}|\d{4}(?:[ -]\d{4}){3}(?:[ -]\d{3})?|\d{4}[ -]\d{6}[ -]\d{5}|\d{13,19}|\d{9})(?![A-Za-z0-9_%+@]|[.-]\d)`;
/** A number GLUED_EMAIL_RE reads glued after a TLD; group 1 when it starts a PII shape. */
export const GLUED_TAIL_SOURCE = String.raw`(${PII_TAIL_SOURCE})|\d{1,3}(?![A-Za-z0-9._%+@-])|\d{4,}(?![A-Za-z0-9._%+@-])`;
const GLUED_TAIL = new RegExp(GLUED_TAIL_SOURCE, "y");
/** How a number glued after a TLD at text[at] is spliced after the address token: "gap" when it starts
 * a PII shape, "alias" for another number, null when GLUED_EMAIL_RE would not read it (#3079). */
export function gluedTailAt(text: string, at: number): "gap" | "alias" | null {
  GLUED_TAIL.lastIndex = at;
  const m = GLUED_TAIL.exec(text);
  if (!m) return null;
  // A number that goes on in groups (`<domain>4111 1111 …`) may open a card or a phone the later passes
  // read whole: an alias, glued to its first digit, left it in clear (regression of #3079).
  return m[1] || NUMBER_GROUP_NEXT.test(text.slice(at + m[0].length, at + m[0].length + 2)) ? "gap" : "alias";
}
const NUMBER_GROUP_NEXT = /^[ \t]\d/;
export const GLUED_EMAIL_RE = new RegExp(
  String.raw`\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)*[A-Za-z0-9-]+\.[A-Za-z]{2,}(?=\d{1,3}(?![A-Za-z0-9._%+@-])|${PII_TAIL_SOURCE}|\d{4,}(?![A-Za-z0-9._%+@-])|(?<!ANON)_)`,
  "g",
);

const LOCAL = /[A-Za-z0-9._%+-]/;
const WORD = /[A-Za-z0-9_]/;
const DIGIT_LED = /^\+?\d/; // a local part the account pass's glued reading refuses: a card or phone tail
// #3101: the e-mail pass refuses only a digit-led local part right after a digit or ")" (and a space),
// the tail of a number such as "555 010 0123" a later pass reads whole. A "+" starts a number.
const numberTail = (text: string, from: number, value: string) =>
  /^\d/.test(value) && /[\d)][ \t/]?$/.test(text.slice(Math.max(0, from - 2), from));

export type AtReplacer = (match: string, offset: number, whole: string) => string;

/** A matcher of a `\b<local part>@…` regex, usable with String.replace like the regex itself. */
export interface AtAnchored {
  [Symbol.replace](text: string, fn: AtReplacer): string;
}

const isWord = (ch: string | undefined) => ch !== undefined && WORD.test(ch);

// The first index in [from, last] where `\b` holds, or -1.
function firstBoundary(text: string, from: number, last: number): number {
  for (let p = from; p <= last; p++) if (isWord(text[p - 1]) !== isWord(text[p])) return p;
  return -1;
}

/**
 * How a scanner reads what stands before a match (#3076). `plus`: a `+` right before a digit-led match
 * is a phone prefix and goes into the match. `lead`: a match right after an "@" whose local part failed
 * (`<user>@<name>N@<domain>`) is one address with that chain of local parts; "chain" takes the chain
 * into the match, "skip" leaves the whole match to a later pass, which reads it with its chain, when
 * one of `deferTo` (that pass's patterns) matches where the match starts.
 */
export interface AtLead {
  readonly plus?: boolean;
  readonly lead?: "chain" | "skip";
  readonly deferTo?: readonly RegExp[];
  /** A match `fn` leaves as it is, right before another "@", is read again as the chain of the match
   * at that "@" (#3093): `<user>@<name>.<tld>N@<domain>` holds the account behind the last "@". */
  readonly defer?: boolean;
  /** A match one of these patterns reads LONGER from the same start is left to the pass that runs it
   * (#3100): the e-mail pattern backtracks to a shorter domain where the glued one reads the address
   * whole. A digit-led match never yields, as that pass refuses those. One sticky attempt per match. */
  readonly longer?: readonly RegExp[];
  /** The policy's CARD and PHONE switches: a chain never takes a part inside a number they read. */
  readonly readers?: NumberReaders;
}

// The start of the chain of `<local>@` parts that ends at the "@" before `start`, or -1 when there is
// none. Each local part opens at a word boundary, as the regex's own opener; leading `.`, `-` or `+`
// stay outside, and the chain stops there. The walk never reaches back past `cursor`: linear (#3055).
// It stops too before a part that starts inside a card or phone number the later passes read whole.
function chainStart(text: string, start: number, cursor: number, inside: Inside): number {
  let q = -1;
  for (let s = start; s - 1 >= cursor && text[s - 1] === "@";) {
    let r = s - 1;
    while (r > cursor && LOCAL.test(text[r - 1])) r--;
    const b = firstBoundary(text, r, s - 2);
    if (b < 0 || inside(text, b)) break;
    q = b;
    if (b !== r) break;
    s = r;
  }
  return q;
}

/** Whether a local part at text[from] starts inside a number a later pass reads (anonNumberLead.ts). */
type Inside = (text: string, from: number) => boolean;

// A match `defer` left as it is: where its chain starts, and the "@" right after it.
type Pending = Readonly<{ from: number; at: number }>;
const NO_PENDING: Pending = { from: -1, at: -1 };

// The start of the chain before a match whose local part starts at `start`, before the "@" at `at`, or
// -1. Behind a deferred match it is that match's chain (#3093): the walk never reaches back past the
// "@" after it, nor past `cursor`, so the scan stays linear (#3055).
function leadStart(
  ...[text, start, at, cursor, pend, inside]: [string, number, number, number, Pending, Inside]
): number {
  const q = chainStart(text, start, Math.max(cursor, pend.at + 1), inside);
  if (pend.at < 0) return q;
  // Its domain, right after its "@", or a chain that reaches back to that "@": the deferred chain.
  return pend.at === at || start === pend.at + 1 || q === pend.at + 1 ? pend.from : q;
}

/** True when one of the sticky `res` matches at `at`. */
function readsAt(res: readonly RegExp[], text: string, at: number): boolean {
  return res.some((r) => ((r.lastIndex = at), r.test(text)));
}

/**
 * `re` must open with `\b` and a local part of [A-Za-z0-9._%+-] (at least `minLocal` of them) that
 * ends at an "@", like UPN_ACCT and EMAIL_RE; its flags other than g/y are kept.
 */
export function atAnchored(re: RegExp, minLocal: number, opts: AtLead = {}): AtAnchored {
  const sticky = new RegExp(re.source, re.flags.replace(/[gy]/g, "") + "y");
  const unbounded = new RegExp(re.source.replace(/^\\b/, ""), sticky.flags); // read at a card cut (#3117)
  const deferTo = (opts.deferTo ?? []).map((d) => new RegExp(d.source, "y"));
  const longer = (opts.longer ?? []).map((d) => new RegExp(d.source, "y"));
  const inside: Inside = (text, from) => startsInsideNumber(text, from, opts.readers);
  return {
    [Symbol.replace](text: string, fn: AtReplacer): string {
      let out = "";
      let cursor = 0; // the end of the last match: the regex resumes its search there
      let pend: Pending = NO_PENDING; // the last match `defer` left to the next "@" (#3093)
      for (let at = text.indexOf("@", cursor); at !== -1; at = text.indexOf("@", at + 1)) {
        let start = at;
        while (start > cursor && LOCAL.test(text[start - 1])) start--;
        const cut = localStartAfterCard(text, start); // never the last group of a card (#3092)
        // A local part glued to the card's last digit (#3117) starts at the cut, with no \b there.
        const glued = cut > start && isWord(text[cut - 1]) && cut <= at - minLocal;
        start = cut;
        const p = glued ? cut : firstBoundary(text, start, at - minLocal);
        if (p < 0) continue;
        const rx = glued ? unbounded : sticky;
        rx.lastIndex = p;
        const m = rx.exec(text);
        if (!m) continue;
        const end = p + m[0].length;
        const q = opts.lead && p === start ? leadStart(text, start, at, cursor, pend, inside) : -1;
        let from = q >= 0 && opts.lead === "chain" ? q : p;
        if (opts.plus && from > cursor && text[from - 1] === "+" && /\d/.test(text[from])) from--;
        const value = text.slice(from, end);
        const skip =
          (q >= 0 && opts.lead === "skip" && readsAt(deferTo, text, p)) ||
          (!numberTail(text, from, value) &&
            longer.some((r) => ((r.lastIndex = p), r.test(text) && r.lastIndex > end)));
        const result = skip ? value : fn(value, from, text);
        if (opts.defer && result === value && text[end] === "@") {
          pend = inside(text, from) ? NO_PENDING : { from, at: end }; // never a number's last group
          continue;
        }
        out += text.slice(cursor, from) + result;
        cursor = end;
        pend = NO_PENDING;
        if (cursor > at + 1) at = cursor - 1; // the next "@" lies at or after the match's end
      }
      return out + text.slice(cursor);
    },
  };
}

/** The scanners of one policy's number readers (`readers`: its CARD and PHONE switches). */
interface Scanners {
  /** UPN_ACCT (anonUsernames.ts) read by the scanner; its opener is `\b[A-Za-z0-9._%+-]{2,}@`. A `+`
   * before a digit-led account goes into it (#3076). */
  readonly upn: AtAnchored;
  /** `upn` with EMAIL on: an account behind a chain of local parts that an e-mail pattern reads is
   * the e-mail pass's, which masks the chain with it (#3076). */
  readonly upnEmail: AtAnchored;
  readonly email: AtAnchored;
  readonly gluedChain: AtAnchored;
}
const SCANNERS = new Map<string, Scanners>();
function scanners(readers?: NumberReaders): Scanners {
  const key = `${readers?.CARD === true}/${readers?.PHONE === true}`;
  const hit = SCANNERS.get(key);
  if (hit) return hit;
  const r = { readers };
  const made: Scanners = {
    upn: atAnchored(UPN_ACCT, 2, { ...r, plus: true, lead: "chain", defer: true }),
    upnEmail: atAnchored(UPN_ACCT, 2, {
      ...r,
      plus: true,
      lead: "skip",
      deferTo: [EMAIL_RE, GLUED_EMAIL_RE],
    }),
    email: atAnchored(EMAIL_RE, 1, { ...r, plus: true, lead: "chain", longer: [GLUED_EMAIL_RE] }),
    gluedChain: atAnchored(GLUED_EMAIL_RE, 1, { ...r, plus: true, lead: "chain" }),
  };
  SCANNERS.set(key, made);
  return made;
}

/** The account reader: the e-mail-aware one with the EMAIL category on. */
export function upnScan(email: boolean, readers?: NumberReaders): AtAnchored {
  const s = scanners(readers);
  return email ? s.upnEmail : s.upn;
}

/**
 * The account reader's mint with EMAIL off: a match on an internal domain (after its last "@") is an
 * account, and each lead name of its chain a user name (#3093); any other match stays as it is.
 */
export function accountChain(
  internal: (domain: string) => boolean,
  account: (a: string) => string,
  user: (u: string) => string,
): (m: string) => string {
  return (m) => {
    const last = m.lastIndexOf("@");
    if (!internal(m.slice(last + 1))) return m;
    const k = m.lastIndexOf("@", last - 1);
    if (k < 0) return account(m);
    const tail = account(m.slice(k + 1)); // first, as the seeded reader mints it (anonTokenAccounts.ts)
    const names = m.slice(0, k).split("@");
    return `${names.map((n) => user(n)).join("@")}@${tail}`;
  };
}
const multiAt = (m: string) => m.indexOf("@") !== m.lastIndexOf("@");
type Ended = (result: string, value: string, at: number, end: number, text: string) => string;
/** The call's token ends: `gap` splices a token before a number that starts a PII shape (#3079). */
export type GluedEnds = Readonly<{ ended: Ended; gap: Ended }>;

/**
 * The e-mail pass: `mint(address, glued)` gives each address its replacement. A glued address is
 * spliced through `ended`, so the digit after its token keeps a delimiter. A digit-led local part after
 * a digit or ")" may be the tail of a phone number a later pass masks whole, so it is not read as glued. An
 * address with a chain of local parts is one address, never an account (#3076).
 */
export function replaceEmails(
  text: string,
  mint: (m: string, glued: boolean) => string,
  ends: GluedEnds,
  readers?: NumberReaders,
): string {
  const s = scanners(readers);
  const out = text.replace(s.email, (m) => mint(m, false));
  return gluedAddresses(out, s.gluedChain, (m) => mint(m, !multiAt(m)), ends, numberTail);
}

/** Each address with a number or `_` glued after its TLD (GLUED_EMAIL_RE), replaced with `mint(address)`. */
export function replaceGluedAddresses(
  text: string,
  mint: (m: string) => string,
  ends: GluedEnds,
  readers?: NumberReaders,
): string {
  return gluedAddresses(text, scanners(readers).gluedChain, mint, ends); // accountChain splits it (#3093)
}

function gluedAddresses(
  text: string,
  scan: AtAnchored,
  mint: (m: string) => string,
  ends: GluedEnds,
  refuse: (text: string, from: number, value: string) => boolean = (_t, _f, v) => DIGIT_LED.test(v),
): string {
  return text.replace(scan, (m, at, w) => {
    if (refuse(w, at, m)) return m;
    const end = at + m.length;
    return (gluedTailAt(w, end) === "gap" ? ends.gap : ends.ended)(mint(m), m, at, end, w);
  });
}
