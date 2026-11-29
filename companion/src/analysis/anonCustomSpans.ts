import { isIP, type BlockList } from "node:net";
import type { AnonTokenCategory, CustomEntity } from "./anonymize.js";
import {
  cidrBlock,
  parseCidr,
  validatePatternEntity,
  wildcardMatchSpan,
  wildcardRegExp,
} from "./anonPatterns.js";
import { findIpv6Literals } from "./anonIpv6Scan.js";
import { matchSpans, type LongValueMatcher } from "./anonChunkedMatch.js";
import { cardCutStarts, cutsCard } from "./anonCardEdges.js";
import {
  knownValueRegExp,
  savedAddressEnd,
  spliceBeforeDigit,
  yieldsToAddress,
  type GluedSplice,
} from "./anonGluedKnown.js";

// One pass over the original text for every custom entity — exact values, wildcard patterns and
// IPv4 ranges (#2946). Matching each kind in turn over already-tokenized text could tokenize a
// token ("prod-ANON_USER_1"), which restore() cannot undo. So every matcher reports spans on the
// SAME text and the text is rewritten once. Overlapping matches are MERGED into one span, never
// dropped: dropping the shorter of two crossing matches left its uncovered part in clear text
// ("payroll.corp.example/secret" under "*.corp.example" and "corp.example/secret"). The merged
// span takes the category of its longest member. IPv6 range literals are found here too, in the
// same coordinates, so a longer custom value that encloses one is still hidden whole.
//
// With the IP category on, anonymize.ts sets IPv6 addresses aside before this pass runs.
// groupWithLiterals() is the hand-off (#2950): it runs on the text before that, so a custom
// value that extends past an address (encloses it, starts or ends inside it, or touches it) is
// set aside WITH the address as one span and becomes one token. A custom match that lies wholly
// inside an address leaves the address whole, as before.

export interface CompiledCustom {
  exact: Array<{ re: RegExp | LongValueMatcher; category: AnonTokenCategory }>;
  wildcards: Array<{ re: RegExp; category: AnonTokenCategory }>;
  ranges: Array<{ block: BlockList; category: AnonTokenCategory }>;
  /** The CARD category on: a saved reading that cuts a grouped card is skipped there (#3092). */
  cards?: boolean;
  /** The EMAIL category on: a saved domain inside a longer address domain yields to the e-mail pass (#3127). */
  email?: boolean;
  /** The values that may claim a glued pair (#3081, #3105): see `PAIR_READINGS`. */
  own?: CompiledCustom;
  /** Exact IPv4 values and their categories: a value equal to a pair's part (#3105). */
  values?: ReadonlyMap<string, AnonTokenCategory>;
}

// The categories the detectors save as readings of a glued pair (#3058, #3062). A saved reading in one of
// them does not claim the pair on a seeded call (it is split again); an analyst's own entry does (#3105).
const PAIR_READINGS: ReadonlySet<AnonTokenCategory> = new Set(["IP", "EXTIP", "CARD", "PHONE", "REG", "CMD"]);

export interface CustomSpan {
  start: number;
  end: number;
  category: AnonTokenCategory;
}

/**
 * Compile the custom list once per anonymizer. An EXTIP entry is skipped when public IPs stay
 * visible (the redacted export): policy says adversary infrastructure stays readable there. A
 * stored pattern that fails validation (a hand-edited file) masks its literal spelling, which is
 * what it did before patterns existed; the dashboard flags it. `on`: the policy's categories.
 */
export function compileCustomEntities(
  entities: readonly CustomEntity[],
  maskPublicIps: boolean,
  on: Partial<Record<AnonTokenCategory, boolean>> = {},
): CompiledCustom {
  const flags: Flags = { cards: on.CARD === true, email: on.EMAIL === true };
  const own = entities.filter((e) => e.analyst || !PAIR_READINGS.has(e.category));
  const values = new Map(
    own
      .filter(
        (e) => isIP(e.value) === 4 && e.match !== "pattern" && (maskPublicIps || e.category !== "EXTIP"),
      )
      .map((e) => [e.value.toLowerCase(), e.category] as const),
  );
  const ownCompiled = { ...compileList(own, maskPublicIps, flags), values };
  return { ...compileList(entities, maskPublicIps, flags), own: ownCompiled };
}

/** What the glued-pair pass needs to let the custom values claim a pair (#3081, #3105). */
export function pairClaim(
  c: CompiledCustom,
  mint: (category: AnonTokenCategory, value: string) => string,
): {
  spans: (text: string) => CustomSpan[];
  equal?: (value: string) => AnonTokenCategory | undefined;
  mint: (category: AnonTokenCategory, value: string) => string;
} {
  const own = c.own ?? { exact: [], wildcards: [], ranges: [] };
  const values = own.values?.size ? own.values : undefined; // none: the pass skips the pairs
  return {
    spans: (t) => findCustomSpans(t, own),
    equal: values && ((v) => values.get(v.toLowerCase())),
    mint,
  };
}

type Flags = Pick<CompiledCustom, "cards" | "email">;

function compileList(
  entities: readonly CustomEntity[],
  maskPublicIps: boolean,
  flags: Flags,
): CompiledCustom {
  const out: CompiledCustom = { exact: [], wildcards: [], ranges: [], ...flags };
  for (const e of entities) {
    if (!e.value) continue;
    if (e.category === "EXTIP" && !maskPublicIps) continue;
    const valid = e.match === "pattern" && validatePatternEntity(e) === null;
    if (!valid) out.exact.push({ re: knownValueRegExp(e.value, e.category), category: e.category });
    else if (e.category === "IP" || e.category === "EXTIP") {
      const cidr = parseCidr(e.value);
      if (typeof cidr !== "string") out.ranges.push({ block: cidrBlock(cidr), category: e.category });
    } else out.wildcards.push({ re: wildcardRegExp(e.value, e.category), category: e.category });
  }
  return out;
}

/** The category of the first custom range holding this address, or null. */
export function rangeCategory(c: CompiledCustom, ip: string): AnonTokenCategory | null {
  const family = isIP(ip);
  if (family === 0) return null;
  for (const r of c.ranges) if (r.block.check(ip, family === 6 ? "ipv6" : "ipv4")) return r.category;
  return null;
}

const IPV4_CANDIDATE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
// Wider than anonymize.ts's IPV6_RE on purpose: a range must catch "fd00:abcd::" (terminal ::)
// and "::ffff:10.20.1.1". Every candidate is validated with isIP before it counts.
const IPV6_CANDIDATE = /(?<![\p{L}\p{N}_:.])[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*(?![\p{L}\p{N}_:])/gu;
const SENTINEL = /[]/u;

interface Candidate extends CustomSpan {
  kind: number; // 0 exact, 1 wildcard, 2 range — the tie-break order
}

function rangeCandidates(text: string, c: CompiledCustom): Candidate[] {
  const out: Candidate[] = [];
  for (const re of [IPV4_CANDIDATE, IPV6_CANDIDATE])
    for (const m of text.matchAll(re)) {
      const ip = m[0].replace(/\.+$/, "");
      const category = rangeCategory(c, ip);
      if (category) out.push({ start: m.index ?? 0, end: (m.index ?? 0) + ip.length, category, kind: 2 });
    }
  // IPV6_CANDIDATE cannot start inside a word, so "node12:fd00::1" and "Evtx::fd00::1" need the IP
  // category's scan (#2953). A complete address outside the range stays whole, and a match must
  // end its token ("fd00::beefMethod" is not an address).
  const inRange = (ip: string) => (rangeCategory(c, ip) ? "keep" : null);
  for (const s of findIpv6Literals(text, inRange, { splitUnknown: false, wholeToken: true })) {
    const category = rangeCategory(c, text.slice(s.start, s.end));
    if (category) out.push({ ...s, category, kind: 2 });
  }
  return out;
}

// The readings a call before #3092 saved with a card's first or last group cut into them (`10.0.0.<first>`,
// `<last>.lee`): with the CARD category on, such a value is skipped where it cuts a card, so the card
// pass reads the card whole. It still matches anywhere else.
const CARD_CUT_READINGS: ReadonlySet<AnonTokenCategory> = new Set(["IP", "EXTIP", "USER", "EMAIL"]);
// #3127: with EMAIL on, a saved domain or host inside a longer address domain yields to the e-mail pass.
const ADDRESS_YIELDS: ReadonlySet<AnonTokenCategory> = new Set(["DOMAIN", "HOST"]);

// A saved user name glued straight after a card (`<card>lee@…`): a fresh call cuts the local part after
// the card's last group and mints the name (#3117), but the value's word boundary refused it here, so a
// seeded call left it in clear. It is read with the card's last digit set apart.
type CardCuts = Readonly<{ starts: ReadonlySet<number>; apart: string }>;
// Built in one pass, only when a USER value is saved, and kept for the next call on the same text:
// candidates() runs several times per apply, and rebuilding the text once per cut was quadratic.
let lastCuts: Readonly<{ text: string; cuts: CardCuts }> | null = null;
function cardCuts(text: string): CardCuts {
  if (lastCuts?.text === text) return lastCuts.cuts;
  const starts = cardCutStarts(text);
  let apart = text;
  if (starts.length > 0) {
    const units = text.split(""); // UTF-16 code units, the coordinates cardCutStarts reports
    for (const p of starts) units[p - 1] = " ";
    apart = units.join("");
  }
  const cuts = { starts: new Set(starts), apart };
  lastCuts = { text, cuts };
  return cuts;
}
function afterCardCuts(cuts: CardCuts, re: RegExp | LongValueMatcher): Candidate[] {
  if (cuts.starts.size === 0) return [];
  return matchSpans(re, cuts.apart)
    .filter(([start]) => cuts.starts.has(start))
    .map(([start, end]) => ({ start, end, category: "USER" as const, kind: 0 }));
}

function candidates(text: string, c: CompiledCustom): Candidate[] {
  const out: Candidate[] = [];
  for (const { re, category } of c.exact) {
    const yields = c.email === true && ADDRESS_YIELDS.has(category);
    let floor = 0;
    let inAddress = false;
    for (const [start, cut] of matchSpans(re, text)) {
      inAddress = yields && yieldsToAddress(text, start, cut, floor, inAddress);
      floor = cut;
      if (inAddress) continue; // the e-mail pass reads the longer domain whole (#3127)
      const end = savedAddressEnd(text, start, cut, category); // a saved cut address (#3100)
      if (c.cards && CARD_CUT_READINGS.has(category) && cutsCard(text, start, end)) continue;
      out.push({ start, end, category, kind: 0 });
    }
    if (category === "USER") out.push(...afterCardCuts(cardCuts(text), re));
  }
  for (const { re, category } of c.wildcards)
    for (const m of text.matchAll(re)) {
      const span = wildcardMatchSpan(m);
      if (span) out.push({ ...span, category, kind: 1 });
    }
  if (c.ranges.length > 0) out.push(...rangeCandidates(text, c));
  return out;
}

/** Non-overlapping custom spans on `text`, in text order; overlapping matches are merged. */
export function findCustomSpans(text: string, c: CompiledCustom): CustomSpan[] {
  const all = candidates(text, c).filter(
    (s) => !SENTINEL.test(text[s.start - 1] ?? "") && !SENTINEL.test(text[s.end] ?? ""),
  );
  all.sort((a, b) => a.start - b.start || b.end - a.end);
  const merged: CustomSpan[] = [];
  let group: Candidate[] = [];
  let end = -1;
  const flush = () => {
    if (group.length === 0) return;
    const lead = group.reduce((best, s) => (dominates(s, best) ? s : best));
    merged.push({ start: group[0].start, end, category: lead.category });
  };
  for (const s of all) {
    if (s.start >= end) {
      flush();
      group = [];
    }
    group.push(s);
    end = Math.max(end, s.end);
  }
  flush();
  return merged;
}

// Longest wins; then exact before pattern before range; then leftmost.
function dominates(a: Candidate, b: Candidate): boolean {
  const len = a.end - a.start - (b.end - b.start);
  return len > 0 || (len === 0 && (a.kind < b.kind || (a.kind === b.kind && a.start < b.start)));
}

/** Rewrite `text` once, replacing each span with what `mint` returns for its real value. A saved domain
 * or host may end before a glued number (#3093): its token is spliced there through `ends.gap`. */
export function spliceSpans(
  text: string,
  spans: readonly CustomSpan[],
  mint: (category: AnonTokenCategory, real: string) => string,
  ends?: { gap: GluedSplice },
): string {
  let out = "";
  let at = 0;
  for (const s of spans) {
    const real = text.slice(s.start, s.end);
    out +=
      text.slice(at, s.start) +
      spliceBeforeDigit(ends?.gap, mint(s.category, real), real, s.start, s.end, text);
    at = s.end;
  }
  return out + text.slice(at);
}

/** A span set aside before the other passes: an IPv6 address (category null) or a custom group. */
export interface ReservedSpan {
  start: number;
  end: number;
  category: AnonTokenCategory | null;
}

interface Piece {
  start: number;
  end: number;
  cand: Candidate | null; // null for an IPv6 address
}

/**
 * Merge IPv6 address spans with the custom matches on the SAME text (#2950). Overlapping pieces
 * join one group; a custom match that touches an address joins it too, because a match next to a
 * set-aside address is dropped later and would stay in clear. A group with no custom match, or one
 * address whose custom matches all lie inside it, keeps each address on its own (category null).
 * Any other group is one span with the category of its dominant custom match. `shut` (fail-closed) and
 * `base` (an address category, or null) tell whether an address is masked anyway: one that would stay
 * in clear (public, masking off) is taken by a custom match that covers all of it (#3107).
 */
export function groupWithLiterals(
  text: string,
  c: CompiledCustom,
  literals: ReadonlyArray<{ start: number; end: number }>,
  shut: (a: { start: number; end: number }) => boolean = () => true,
  base: (address: string) => unknown = () => true,
): ReservedSpan[] {
  const masked = (a: Piece) => shut(a) || base(text.slice(a.start, a.end));
  const pieces: Piece[] = [
    ...literals.map((l) => ({ start: l.start, end: l.end, cand: null })),
    ...candidates(text, c)
      .filter((s) => !SENTINEL.test(text[s.start - 1] ?? "") && !SENTINEL.test(text[s.end] ?? ""))
      .map((s) => ({ start: s.start, end: s.end, cand: s })),
  ].sort((a, b) => a.start - b.start || b.end - a.end);
  const out: ReservedSpan[] = [];
  let group: Piece[] = [];
  let end = -1;
  let endIsAddress = false;
  for (const p of pieces) {
    const touches = p.start === end && (endIsAddress || p.cand === null);
    if (p.start > end || (p.start === end && !touches)) {
      out.push(...resolveGroup(group, masked, text));
      group = [];
    }
    group.push(p);
    if (p.end > end) [end, endIsAddress] = [p.end, p.cand === null];
    else if (p.end === end && p.cand === null) endIsAddress = true;
  }
  out.push(...resolveGroup(group, masked, text));
  return out;
}

function resolveGroup(group: readonly Piece[], masked: (a: Piece) => unknown, text: string): ReservedSpan[] {
  const addresses = group.filter((p) => p.cand === null);
  const custom = group.flatMap((p) => (p.cand ? [p.cand] : []));
  if (addresses.length === 0) return []; // custom only: the custom pass handles it
  const head = cutHead(addresses, custom, masked, text);
  if (head) return [{ start: head.start, end: head.end, category: head.category }];
  const inside = (s: Candidate) => addresses.some((a) => a.start <= s.start && s.end <= a.end);
  // #3107: an exact value (kind 0) that is the whole address; a range is masked in the address pass
  const whole = (a: Piece) => custom.some((s) => s.kind === 0 && s.start === a.start && s.end === a.end);
  const alone =
    addresses.length === 1 && custom.every(inside) && (masked(addresses[0]) || !whole(addresses[0]));
  if (custom.length === 0 || alone)
    return addresses.map((a) => ({ start: a.start, end: a.end, category: null }));
  const lead = custom.reduce((best, s) => (dominates(s, best) ? s : best));
  const start = Math.min(...group.map((p) => p.start));
  return [{ start, end: Math.max(...group.map((p) => p.end)), category: lead.category }];
}

/**
 * #3128: one address read as "<custom value>:<n>" and cut from a dotted run ("<v6>:10.0.0.5" read as
 * "<v6>:10"). The custom value is the whole address before the ":", so it is its own span and the run
 * after it goes to the IPv4 pass. Only when the address would otherwise go back in clear.
 */
function cutHead(
  addresses: readonly Piece[],
  custom: readonly Candidate[],
  masked: (a: Piece) => unknown,
  text: string,
): Candidate | undefined {
  const a = addresses[0];
  if (addresses.length !== 1 || !/^\.\d/.test(text.slice(a.end, a.end + 2))) return undefined;
  if (custom.some((s) => s.end > a.end) || masked(a)) return undefined;
  return custom.find((s) => s.kind === 0 && s.start === a.start && s.end < a.end && text[s.end] === ":");
}
