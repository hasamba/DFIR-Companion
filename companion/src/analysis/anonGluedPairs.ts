import type { AnonTokenCategory } from "./anonymize.js";
import { pairClaim, type CompiledCustom, type CustomSpan } from "./anonCustomSpans.js";
import { AMEX, C16, C19, type CardShape, cardOk, isCardNumber, replaceEach } from "./anonPiiPatterns.js";
import { readCardsAsBefore, readGluedIpv4AsBefore, replaceGluedIpv4 } from "./anonPiiPatterns.js";
import type { TokenEnds } from "./anonTokenLiterals.js";
import { ambiguousRun, runCuts, wholeRunIsCard } from "./anonCardRunCuts.js";
import { replaceWordGluedIpv4 } from "./anonWordGluedIpv4.js";
export { keepWordGlued } from "./anonWordGluedIpv4.js"; // for the IPv4 pass (#3099)

// Values glued to each other (#3062): a card glued to an IPv4 address (either order), or two
// addresses glued together, were read as one value and the rest was left in clear. Each part now
// gets its own token. A pair is split only where both parts read exactly: four in-range octets each,
// the card shape's fixed group widths, and a bare card only as exactly sixteen digits. A bare card of
// 13-19 digits is split off only before an INTERNAL address (#3072); before a public address a bare run
// is never cut into a card window (#3062).
//
// The pass runs BEFORE the custom pass: a value saved on an earlier call cannot match inside a glued
// run (its edge is a digit), so the pair must be split first or a saved #3058 reading claims it.
// For the same reason every split also mints what #3058 read in the pair (saved pairs only): a later
// call that cannot split it (a category off, public masking off) then hides it as before.

/** What the pass needs from the anonymizer. `ip` / `card`: whether those categories are on. */
export interface PairRules {
  readonly ip: boolean;
  readonly card: boolean;
  readonly category: (ip: string) => AnonTokenCategory | null;
  readonly internal: (ip: string) => boolean;
  readonly assign: (category: AnonTokenCategory, raw: string) => string;
  /** Whether the PHONE category is on: a phone number that starts in a glued address's last number (#3078). */
  readonly phone: boolean;
  /** The call's token ends: `ended` splices a token before a digit (#2992), `aliasEnd` (#3071). */
  readonly ends: Pick<TokenEnds, "aliasEnd" | "ended">;
  /** Whether the REG category is on: a SID before a pair is folded into a REG token (review). */
  readonly reg?: boolean;
  /** False: no address glued after a word is split off. A profile name keeps its one token, as before. */
  readonly word?: boolean;
  /** The custom values: a value that crosses a pair claims it before the split (#3081). */
  readonly claim?: { custom: CompiledCustom; mint: PairClaim["mint"] };
}

/** The custom values (#3081): where they match, and how the custom pass mints one. */
interface PairClaim {
  readonly spans: (text: string) => readonly CustomSpan[];
  /** The category of a custom value equal to `value` (#3105), if any. */
  readonly equal?: (value: string) => AnonTokenCategory | undefined;
  readonly mint: (category: AnonTokenCategory, value: string) => string;
}

const V4 = String.raw`\d{1,3}(?:\.\d{1,3}){3}`;
const HEAD3 = String.raw`\d{1,3}\.\d{1,3}\.\d{1,3}`;
// Not inside a word or a dotted run, nor after an address group ("abcd:", anonTailJoin's place).
// A pair never starts at a SID's number (review): one that started at the RID left the SID's prefix in
// clear. A pair after a SID is matched with the SID in front (group 1); the SID gets a REG token.
const SID_HEAD = String.raw`(?:\b([Ss]-1-5-21(?:-\d{1,10}){0,3}-)|(?<![Ss]-1-5-21(?:-\d{1,10}){0,3}-))`;
const V4_START = String.raw`(?<![\w.]|[0-9A-Fa-f]:)`;
type Shape = {
  readonly src: string;
  readonly shape: CardShape;
  readonly bare: boolean;
  readonly alone: boolean;
  readonly front?: boolean;
};
// `alone`: with the address left in clear, the card may still be split off (no #3058 reading hid any
// of it, or it is checked below). A 4-4-4-4 card keeps its #3058 reading (the first octet with it).
const SHAPES: readonly Shape[] = [
  { src: String.raw`\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{3}`, shape: C19, bare: false, alone: true },
  { src: String.raw`\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}`, shape: C16, bare: false, alone: false },
  { src: String.raw`\d{4}[ -]\d{6}[ -]\d{5}`, shape: AMEX, bare: false, alone: true },
  { src: String.raw`\d{16}`, shape: C16, bare: true, alone: true },
];
// A grouped card with one to three digits glued in front (#3068): judged on its core (the last
// group widths' worth of digits). Split only when both parts are masked; otherwise #3058's reading.
const FRONT: readonly Shape[] = [
  {
    src: String.raw`\d{5,7}[ -]\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{3}`,
    shape: C19,
    bare: false,
    alone: false,
    front: true,
  },
  { src: String.raw`\d{5,7}[ -]\d{4}[ -]\d{4}[ -]\d{4}`, shape: C16, bare: false, alone: false, front: true },
  { src: String.raw`\d{5,7}[ -]\d{6}[ -]\d{5}`, shape: AMEX, bare: false, alone: false, front: true },
];
// A grouped card may be glued to a word (`svc<card>10.0.0.5`), as the card pass reads it (#3108, #3117);
// a bare 16-digit run and a front-glued card keep the word boundary.
function cardOpener(s: Shape): string {
  return s.bare || s.front ? String.raw`(?<![\w.])` : String.raw`(?<![\d.]|ANON_[A-Z]+_)`;
}
const CARD_FIRST = [...SHAPES, ...FRONT].map((s) => ({
  ...s,
  re: new RegExp(String.raw`${SID_HEAD}${cardOpener(s)}(${s.src})(${V4})(?!\w|\.\d)`, "g"),
}));
const IP_FIRST = SHAPES.map((s) => ({
  ...s,
  re: new RegExp(String.raw`${SID_HEAD}${V4_START}(${HEAD3}\.\d{1,3}?)(${s.src})(?!\w)`, "g"),
}));
// Two addresses: the glued middle holds the first one's last octet and the second one's first.
const V4_PAIR_RE = new RegExp(
  String.raw`${SID_HEAD}${V4_START}(${HEAD3})\.(\d{2,6})\.(${HEAD3})(?!\w|\.\d)`,
  "g",
);
// A bare digit run glued before an address (#3072): the address's first octet is the run's last 1-3 digits.
const BARE_RUN_RE = new RegExp(String.raw`${SID_HEAD}(?<![\w.])(\d{14,22})\.(${HEAD3})(?!\w|\.\d)`, "g");
const OCTET = /^(?:0|[1-9]\d?|1\d\d|2[0-4]\d|25[0-5])$/;
const validV4 = (ip: string) => ip.split(".").every((p) => Number(p) <= 255);
const lastOctetOk = (ip: string) => OCTET.test(ip.slice(ip.lastIndexOf(".") + 1)) && validV4(ip);
const digitsOf = (raw: string) => raw.replace(/[ -]/g, "");
/** The digits a card match is judged on: a front-glued one by its last group widths' worth. */
const coreOf = (raw: string, s: Shape) =>
  s.front ? digitsOf(raw).slice(-s.shape.widths.reduce((n, w) => n + w, 0)) : digitsOf(raw);

/** A match's SID head ("" without one), its groups after the head, and the glued run itself. */
function headOf(m: RegExpExecArray) {
  const head = m[1] ?? "";
  return { head, g: m.slice(2), run: m[0].slice(head.length), at: m.index + head.length };
}

/**
 * A pair's output after its SID head: the head gets a REG token with the REG category on. A first part
 * left in clear (suppressed, or not masked) keeps the head as is: the SID pass reads it with the RID.
 */
function withHead(head: string, rest: string, r: PairRules): string {
  return !head || !r.reg || /^\d/.test(rest) ? head + rest : r.assign("REG", head) + rest;
}

/** The minting helpers both passes share. `old` mints what #3058 read in a pair (saved pairs only). */
function minters(r: PairRules) {
  const maskable = (ip: string) => r.ip && r.category(ip) !== null;
  const ip = (a: string) => r.assign(r.category(a) ?? "IP", a);
  const card = (c: string) => r.assign("CARD", c);
  const old = (run: string) => {
    const minted = (head: string, m: string) => {
      const cat = r.ip ? r.category(head) : null;
      return cat ? (r.assign(cat, m), "_") : m;
    };
    const left = r.ip ? readGluedIpv4AsBefore(run, r.internal, minted, r.card) : run;
    if (r.card) readCardsAsBefore(left, card);
  };
  return { maskable, ip, card, old };
}

/** Before the custom pass: each glued pair whose parts are all masked gets one token per part. */
export function replaceGluedPairs(text: string, r: PairRules): string {
  const { maskable, ip, card, old } = minters(r);
  // #3078: a part kept in clear (suppressed) opens with a digit; the token before it is spliced as #2992.
  const join = (first: string, value: string, second: string, m: RegExpExecArray) => {
    const { at } = headOf(m);
    return /^\d/.test(second)
      ? r.ends.ended(first, value, at, at + value.length, m.input) + second
      : first + second;
  };
  let out = r.claim ? claimCrossed(text, r, pairClaim(r.claim.custom, r.claim.mint)) : text;
  if (r.card) {
    // First (#3072): the sixteen-digit shape would cut a shorter card's run at the wrong digit.
    out = replaceEach(out, BARE_RUN_RE, (m) => bareRunSplit(m, r, true));
    for (const s of CARD_FIRST)
      out = replaceEach(out, s.re, (m) => {
        const { head, g, run } = headOf(m);
        const [c, a] = g;
        if (!cardOk(coreOf(c, s), s.shape) || !validV4(a) || !maskable(a)) return null;
        if (s.bare && isCardNumber(c + a.slice(0, a.indexOf(".")))) return null; // CARD_RE's whole run
        return (old(run), withHead(head, join(card(c), c, ip(a), m), r));
      });
    for (const s of IP_FIRST)
      out = replaceEach(out, s.re, (m) => {
        const { head, g, run } = headOf(m);
        const [a, c] = g;
        if (!lastOctetOk(a) || !maskable(a) || !cardOk(digitsOf(c), s.shape)) return null;
        return (old(run), withHead(head, join(ip(a), a, card(c), m), r));
      });
  } else if (r.ip) out = addressesAfterCards(out, r);
  if (!r.ip) return out;
  return replaceEach(out, V4_PAIR_RE, (m) => {
    const res = splitPair(m, maskable, r, ip, old, join);
    return res === null ? null : withHead(headOf(m).head, res, r);
  });
}

/**
 * The glued IPv4 readings (#3058), then an address glued after a word (#3071). A run minted whole also
 * mints the card reading master had of it (saved only, #3068): a later call that leaves the run in
 * clear (public masking off) still hides it.
 */
export function replaceGluedIpv4Runs(text: string, r: PairRules): string {
  const mask = (head: string, run: string) => {
    const cat = r.category(head);
    if (!cat) return run;
    if (r.card) readCardsAsBefore(run, (c) => r.assign("CARD", c));
    return r.assign(cat, run);
  };
  const out = replaceGluedIpv4(text, mask, { cards: r.card });
  const quadFrom = (t: string, at: number) => {
    const k = t.lastIndexOf("ANON_", at);
    return k >= 0 && r.ends.aliasEnd(t, k) === at; // a quad right after a spliced alias
  };
  const midRun = { midRun: true, cards: r.card, quadFrom };
  if (r.word === false) return replaceGluedIpv4(out, mask, midRun);
  const phone = r.phone
    ? (value: string, whole: string) => (r.assign("PHONE", whole), r.assign("PHONE", value))
    : null;
  // A reading in the middle of a dotted run only after the word reader, which reads such a run whole (#3073).
  const worded = replaceWordGluedIpv4(out, { category: r.category, mask, ends: r.ends, phone, card: r.card });
  return replaceGluedIpv4(worded, mask, midRun);
}

/**
 * In the card pass, after the custom pass (so a saved #3058 reading still claims its run when the
 * IP category is off): a card glued to an address left in clear gets its own token. A 4-4-4-4 card
 * keeps its #3058 reading; a bare run CARD_RE reads whole as a card stays CARD_RE's, unless a card
 * split before an internal address also reads (#3072): then the whole run gets one CARD token.
 */
export function replaceCardOnlyPairs(text: string, r: PairRules): string {
  const { maskable, card, old } = minters(r);
  let out = replaceEach(text, BARE_RUN_RE, (m) => bareRunSplit(m, r, false)); // #3072, as above
  for (const s of CARD_FIRST)
    out = replaceEach(out, s.re, (m) => {
      const { head, g, run, at } = headOf(m);
      const [c, a] = g;
      if (!s.alone || !cardOk(digitsOf(c), s.shape) || !validV4(a) || maskable(a)) return null;
      if (s.bare && isCardNumber(c + a.slice(0, a.indexOf(".")))) return null;
      return (old(run), head + r.ends.ended(card(c), c, at, at + c.length, out) + a);
    });
  const bare = IP_FIRST[IP_FIRST.length - 1];
  return replaceEach(out, bare.re, (m) => {
    const { head, g, run } = headOf(m);
    const [a, c] = g;
    if (!lastOctetOk(a) || maskable(a) || !cardOk(c, bare.shape)) return null;
    if (isCardNumber(a.slice(a.lastIndexOf(".") + 1) + c)) return null;
    return (old(run), head + a + card(c));
  });
}

/**
 * A bare card run glued before an internal address (#3072), or null. Each place the address could start
 * is tried; the card part must be 13-19 digits and pass the issuer + Luhn check, the address must be
 * valid and internal, and masked (`masked`) or left in clear by policy. More than one reading (or the
 * whole digit run also reads as a card): the whole run gets one CARD token, so nothing is left in clear.
 */
function bareRunSplit(m: RegExpExecArray, r: PairRules, masked: boolean): string | null {
  const { maskable, ip, card, old } = minters(r);
  const { head, g, run, at } = headOf(m);
  const [digits, tail] = g;
  const cuts = runCuts(digits, tail);
  const hits = cuts.filter(({ a }) => r.internal(a) && maskable(a) === masked);
  const other = hits.length === 0 ? ambiguousRun(cuts, digits, maskable, masked) : null; // #3092
  if (hits.length === 0 && other === null) return null;
  old(run);
  // CARD_RE would also read the whole digit run as a card: unclear, as is more than one split.
  if (other === "whole" || hits.length > 1 || (hits.length === 1 && wholeRunIsCard(digits)))
    return withHead(head, card(run), r);
  const { c, a } = other ?? hits[0];
  const second = masked ? ip(a) : a; // a suppressed address comes back as it is: splice as #3078
  const first = /^\d/.test(second) ? r.ends.ended(card(c), c, at, at + c.length, m.input) : card(c);
  return withHead(head, first + second, r);
}

/**
 * CARD off, IP on (#3092): an address glued after a card-shaped run gets its token, as with CARD on; the
 * card digits stay in clear by policy. The card part must pass the card check, as with CARD on. Of two
 * readings of a bare run, the longest address, so no address digit shows.
 */
function addressesAfterCards(text: string, r: PairRules): string {
  const { maskable, ip } = minters(r);
  let out = replaceEach(text, BARE_RUN_RE, (m) => {
    const { head, g } = headOf(m);
    const cut = runCuts(g[0], g[1])
      .reverse()
      .find(({ a }) => maskable(a));
    return cut ? head + cut.c + ip(cut.a) : null;
  });
  for (const s of CARD_FIRST.filter((x) => !x.bare))
    out = replaceEach(out, s.re, (m) => {
      const { head, g } = headOf(m);
      const [c, a] = g;
      return cardOk(coreOf(c, s), s.shape) && validV4(a) && maskable(a) ? head + c + ip(a) : null;
    });
  return out;
}

/** Two glued addresses, or null. A first address masked whole with a run after it (#3018) is left. */
function splitPair(
  m: RegExpExecArray,
  maskable: (ip: string) => boolean,
  r: PairRules,
  ip: (a: string) => string,
  old: (run: string) => void,
  join: (first: string, value: string, second: string, m: RegExpExecArray) => string,
): string | null {
  const [head, mid, tail] = headOf(m).g;
  if (OCTET.test(mid) && maskable(`${head}.${mid}`)) return null;
  let best: { a: string; b: string; rank: number } | null = null;
  for (let i = 1; i <= 3 && i < mid.length; i++) {
    const [x, y] = [mid.slice(0, i), mid.slice(i)];
    const [a, b] = [`${head}.${x}`, `${y}.${tail}`];
    if (!OCTET.test(x) || !OCTET.test(y) || y === "0" || !validV4(a) || !validV4(b)) continue;
    if (!maskable(b)) continue; // the glued digits of the second address were hidden: keep them so
    const rank = (maskable(a) ? 4 : 0) + (r.internal(a) ? 2 : 0) + (r.internal(b) ? 1 : 0);
    if (!best || rank > best.rank) best = { a, b, rank };
  }
  if (!best) return null;
  old(headOf(m).run);
  return join(maskable(best.a) ? ip(best.a) : best.a, best.a, ip(best.b), m);
}

// #3081: a custom value that crosses a glued pair (it runs over the join, or past either end) was cut by
// the split, and part of it went out in clear: "analyst-added entities win over every detector" broke.
// The custom value and the pair it touches are minted as one custom token instead, so nothing shows.
// The number run the edges cut, and a phone number that starts in the last number, join it.
type Range = readonly [number, number];
const PHONE_REST = /^(?:[-. ]\d{3}[-. ]\d{4}|[-. ]\d{4}|-?\d{7})(?!\d)/;
const NUMBER_TAIL = /^\d*(?:\.\d+)*/;
const NUMBER_HEAD = /(?<![\d.])(?:\d+\.)*\d*(?:[-. ]\d{3}[-. ])?$/;
const NEAR = 64; // how far the edges are widened
// A saved IP, card or phone reading of a pair does not claim it (#3058, #3062): `PairClaim.spans` gives
// only the values that may (anonCustomSpans `PAIR_READINGS`, #3105).

/** Every glued pair the split passes could cut: its whole range and its two parts. */
function pairParts(text: string, r: PairRules): Array<{ all: Range; parts: Range[] }> {
  const found: Array<{ all: Range; parts: Range[] }> = [];
  const add = (re: RegExp, first: number, second: number) => {
    for (const m of text.matchAll(new RegExp(re.source, "g"))) {
      const start = m.index + (m[1]?.length ?? 0); // after a SID head
      const end = m.index + m[0].length;
      found.push({
        all: [start, end],
        parts: [
          [start, start + m[first].length],
          [end - m[second].length, end],
        ],
      });
    }
  };
  if (r.card || r.ip) for (const s of [BARE_RUN_RE, ...CARD_FIRST.map((x) => x.re)]) add(s, 2, 3);
  if (r.card) for (const s of IP_FIRST) add(s.re, 2, 3);
  if (r.ip) add(V4_PAIR_RE, 2, 4);
  return found;
}

/** The range a custom span that crosses the pair `all` claims, widened to the numbers it cuts. */
function widened(text: string, s: CustomSpan, [a, b]: Range): CustomSpan {
  const from = Math.min(s.start, a);
  const before = NUMBER_HEAD.exec(text.slice(Math.max(0, from - NEAR), from))?.[0].length ?? 0;
  const to = Math.max(s.end, b);
  const end = to + (NUMBER_TAIL.exec(text.slice(to, to + NEAR))?.[0].length ?? 0);
  const phone = PHONE_REST.exec(text.slice(end, end + NEAR))?.[0].length ?? 0;
  // #3105: an edge never lands inside a word ("srv01-555-0123 …" cut to "srv"): drop that widening. An
  // address glued after a word is read off it (#3071), so the widening may start there.
  const edge = (i: number) => !cutsWord(text, i) || GLUED_V4.test(text.slice(i, i + 16));
  const left = [from - before, from].find(edge) ?? wordEdge(text, from, -1);
  // A number glued before a word ("…-555-0123someuser") ends there: the word is read on its own.
  const after = (i: number) => !cutsWord(text, i) || (/\d/.test(text[i - 1]) && /\p{L}/u.test(text[i]));
  const right = [end + phone, end, to].find(after) ?? wordEdge(text, to, 1);
  return { start: left, end: right, category: s.category };
}

const WORD = /\w/;
const GLUED_V4 = new RegExp(`^${V4}`);
const cutsWord = (text: string, i: number) => WORD.test(text[i - 1] ?? "") && WORD.test(text[i] ?? "");
/** The edge of the word `i` sits in, moving left (-1) or right (1). */
function wordEdge(text: string, i: number, step: -1 | 1): number {
  let at = i;
  while (cutsWord(text, at)) at += step;
  return at;
}

/** A claim over [start, end). `part`: only that part is the custom value, the rest is read on its own. */
type Claimed = CustomSpan & { readonly part?: Range };

/** How the rest of a run beside a claimed part reads: an address (null: kept in clear by policy), a card,
 * or undefined when it reads as neither (the run is then left to the split). */
function restCategory(r: PairRules, value: string): AnonTokenCategory | null | undefined {
  if (WHOLE_V4.test(value) && validV4(value)) return r.category(value);
  return r.card && isCardNumber(digitsOf(value)) ? "CARD" : undefined;
}

/** A run's first or last address that the split leaves in clear (a public address, masking off) and
 * that equals a custom value (#3105). Every cut of the run is tried: a pair's join is ambiguous. The
 * rest of the run must read whole as an address or a card, so no cut piece of it shows. */
function clearParts(text: string, r: PairRules, claim: PairClaim, [a, b]: Range): Claimed[] {
  if (!r.ip || !claim.equal) return [];
  const clear = (part: Range, rest: Range): Claimed[] => {
    const value = text.slice(...part);
    const category = WHOLE_V4.test(value) && validV4(value) && !r.category(value) && claim.equal?.(value);
    return category && restCategory(r, text.slice(...rest)) !== undefined
      ? [{ start: a, end: b, category, part }]
      : [];
  };
  for (let i = a + 7; i <= b - 7; i++) {
    const found = [...clear([a, i], [i, b]), ...clear([i, b], [a, i])];
    if (found.length > 0) return found.slice(0, 1);
  }
  return [];
}
const WHOLE_V4 = new RegExp(`^${V4}$`);

/** A claimed part's custom token and the rest of the run's own token (or the address policy keeps in
 * clear, spliced after the token as #2992 does). */
function mintPart(text: string, r: PairRules, claim: PairClaim, h: Claimed, [x, y]: Range): string {
  const own = (s: number, e: number) => claim.mint(h.category, text.slice(s, e));
  const rest = (s: number, e: number) => {
    const cat = restCategory(r, text.slice(s, e));
    return cat ? r.assign(cat, text.slice(s, e)) : text.slice(s, e);
  };
  if (x !== h.start) return rest(h.start, x) + own(x, h.end);
  const [first, second] = [own(x, y), rest(y, h.end)];
  return /^\d/.test(second) ? r.ends.ended(first, text.slice(x, y), x, y, text) + second : first + second;
}

/** Each custom value that crosses a glued pair, minted with the pair as one custom token. */
function claimCrossed(text: string, r: PairRules, claim: PairClaim): string {
  const own = claim.spans(text);
  if (own.length === 0 && !claim.equal) return text;
  const pairs = pairParts(text, r);
  const inPart = (s: CustomSpan, parts: Range[]) => parts.some(([x, y]) => s.start >= x && s.end <= y);
  const crossed: Claimed[] = [
    ...own.flatMap((s) =>
      pairs
        .filter(({ all: [a, b], parts }) => s.end > a && s.start < b && !inPart(s, parts))
        .map(({ all }) => widened(text, s, all)),
    ),
    ...pairs.flatMap(({ all }) => clearParts(text, r, claim, all)),
  ];
  if (crossed.length === 0) return text;
  const merged: Claimed[] = [];
  for (const h of crossed.sort((x, y) => x.start - y.start)) {
    const last = merged[merged.length - 1];
    if (last && h.start < last.end)
      merged[merged.length - 1] = { ...last, end: Math.max(last.end, h.end), part: undefined };
    else merged.push(h);
  }
  let out = "";
  let at = 0;
  for (const h of merged) {
    const value = text.slice(h.start, h.end);
    out +=
      text.slice(at, h.start) +
      (h.part ? mintPart(text, r, claim, h, h.part) : claim.mint(h.category, value));
    at = h.end;
  }
  return out + text.slice(at);
}
