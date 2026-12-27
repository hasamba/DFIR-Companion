// The shown text of a web attack match that is too long for its slot (#4295).
//
// A head-only cut hid the part that fired whenever it stood late in a long request. A cut here keeps,
// in this order: the matched part of each rule, the start of the match, and its end. The pieces are
// joined with "…". Only the display is cut: the identity form of a match and its digest are not built
// here. A text that fits is never touched by the callers.
//
// Masking for the AI runs later, on the finished row, and finds a value by the text around it. So a
// piece never starts or ends inside a host name, an address or an account (see boundary), and a cut
// that would part a secret or an encoded block is made on the masked text instead (cutMasked.ts).
//
// PURE — no I/O.

import { maskForCut } from "./cutMasked.js";

/** [start, end) in the shown text of a part that a rule matched. */
export type Span = readonly [number, number];

export interface ShownMatchSource {
  family: string;
  /** The match as it is shown today: at most EXCERPT_MAX characters. */
  excerpt: string;
  /** The whole match, control-escaped. */
  text: string;
  hits: readonly Span[];
}

export interface ShownSlot {
  /** "" for the request target, else `referer:` or `ua:`. */
  label: string;
  matches: readonly ShownMatchSource[];
}

const HIT_MAX = 24; // of one matched part
const HEAD_MIN = 8;
const TAIL_SHOWN = 14;
const START_REACH = 24; // how far a piece may grow to the left to a boundary: a host name or an address
const END_REACH = 12;
const SLOT_MIN = 14; // of one excerpt in a shared slot
const SLOT_FLOOR = 34; // wanted for each excerpt of a row that has several
const SLOTS_CAP = 240;
const URI_MIN = 60;

// Not `.`, `-`, `:` or `@`: they stand inside host names, addresses and accounts. Not `\` either, which
// joins a domain to an account; it separates only in a path (see pathStep).
const SEPARATOR = /[\s;|&?=/"'`<>(),{}…]/;
// The name behind this is an account. Masking knows it by the folder in front of it, so they stay together.
const PROFILE_FOLDER = /[\\/](?:users|home|documents and settings)$/i;

/** True at either side of the slash between a profile folder and the name behind it. */
function beforeAccount(text: string, i: number): boolean {
  const slash = /[\\/]/.test(text[i]) ? i : /[\\/]/.test(text[i - 1]) ? i - 1 : -1;
  return slash >= 0 && PROFILE_FOLDER.test(text.slice(Math.max(0, slash - 25), slash));
}

// A shown match that ends in `password=` or `password:` makes masking for the AI read the row's own text
// behind it as the password, and hide the method and the page (#4247).
export const OPEN_VALUE = /[=:][=:\s]*$/;

// A quote that opens a value (`password='`, `-p "`) and does not close in the same piece. A quote count
// over the whole cut can be even and still leave it open: another piece's quote would pair with it.
const VALUE_QUOTE = /(?:[=:]\s*|(?<!\S)-\w+\s+)(["'])(?:(?!\1).)*$/;

/** The quotes a text leaves open, in the order that closes them. */
export function openQuotes(text: string): string {
  return ["'", '"']
    .filter((q) => text.split(q).length % 2 === 0)
    .sort((a, b) => text.lastIndexOf(b) - text.lastIndexOf(a))
    .join("");
}

/** True at a `\` of a Windows path: its token starts at a drive or holds a second `\`. */
function pathStep(text: string, i: number): boolean {
  if (text[i] !== "\\" && text[i - 1] !== "\\") return false;
  const around = /\S*$/.exec(text.slice(Math.max(0, i - 100), i))?.[0] ?? "";
  const token = around + (/^\S*/.exec(text.slice(i, i + 100))?.[0] ?? "");
  return /:\\|\\[^\\]*\\/.test(token);
}

/** True when a piece may start or end at `i`. An escaped control character (`\x0a`) is a separator. */
function boundary(text: string, i: number): boolean {
  if (i <= 0 || i >= text.length) return true;
  if (beforeAccount(text, i)) return false;
  return (
    pathStep(text, i) ||
    SEPARATOR.test(text[i - 1]) ||
    SEPARATOR.test(text[i]) ||
    /^\\x[0-9a-f]{2}/.test(text.slice(i, i + 4)) ||
    /\\x[0-9a-f]{2}$/.test(text.slice(Math.max(0, i - 4), i))
  );
}

/** The first boundary from `from` to `to`, both ends included, in either direction; -1 when none. */
function seek(text: string, from: number, to: number): number {
  const step = from <= to ? 1 : -1;
  for (let i = from; i !== to + step; i += step) if (boundary(text, i)) return i;
  return -1;
}

function hitPiece(text: string, [from, to]: Span, max: number): Span {
  const left = seek(text, from, Math.max(0, from - START_REACH));
  const start = left >= 0 ? left : Math.max(from, seek(text, from, to));
  const want = Math.min(to, start + max, text.length);
  const right = seek(text, want, Math.min(text.length, want + END_REACH));
  const end = right >= 0 ? right : seek(text, want, start + 1);
  return [start, end >= 0 ? end : want];
}

function merge(spans: readonly Span[]): Span[] {
  const out: Span[] = [];
  for (const [a, b] of [...spans].sort((x, y) => x[0] - y[0])) {
    const last = out[out.length - 1];
    if (last && a <= last[1] + 1) out[out.length - 1] = [last[0], Math.max(last[1], b)];
    else out.push([a, b]);
  }
  return out;
}

/** The pieces joined by "…", no piece ending in an open value, and no quote left open in or after one. */
function render(text: string, pieces: readonly Span[]): string {
  let out = "";
  let end = 0;
  for (const [a, b] of pieces) {
    const piece = text.slice(a, b);
    // A whole match that ends in `:` is a drive letter (`dir C:`).
    const shown = b === text.length && piece.endsWith(":") ? piece : piece.replace(OPEN_VALUE, "");
    const quote = VALUE_QUOTE.exec(shown)?.[1];
    out += `${a > end ? "…" : ""}${shown}${quote ? `…${quote}` : ""}`;
    end = b;
  }
  if (end < text.length && !out.endsWith("…")) out += "…";
  const open = openQuotes(out);
  return !open ? out : `${out}${out.endsWith("…") ? "" : "…"}${open}`;
}

/** The pieces of `text` that fit in `width`, by priority. */
function choose(text: string, hits: readonly Span[], width: number): Span[] {
  const pieces = choosePieces(text, hits, width, HIT_MAX);
  // One matched part can give some of its room to a long last word, such as the file a command read.
  if (hits.length !== 1 || pieces.at(-1)?.[1] === text.length) return pieces;
  for (const hitMax of [HIT_MAX / 2, HIT_MAX / 3]) {
    const shorter = choosePieces(text, hits, width, hitMax);
    if (shorter.at(-1)?.[1] === text.length) return shorter;
  }
  return pieces;
}

function choosePieces(text: string, hits: readonly Span[], width: number, hitMax: number): Span[] {
  let pieces: Span[] = [];
  const add = (span: Span): boolean => {
    if (span[1] <= span[0]) return false;
    const next = merge([...pieces, span]);
    if (render(text, next).length > width) return false;
    pieces = next;
    return true;
  };
  for (const hit of hits.filter(([a, b]) => b > a)) {
    for (let max = hitMax; max >= 4 && !add(hitPiece(text, hit, max)); max -= 4);
  }
  const head = seek(text, Math.min(HEAD_MIN, text.length), Math.min(width, text.length));
  if (head > 0) add([0, head]);
  const at = Math.max(0, text.length - TAIL_SHOWN);
  const right = seek(text, at, text.length - 1);
  // A long last word, such as the name of the file that was read, is kept whole when the width has room.
  const tail = right >= 0 ? right : seek(text, at, Math.max(0, text.length - width));
  if (tail >= 0) add([tail, text.length]);
  // What is left goes to the start.
  for (let k = Math.min(width, text.length); k > 0; k--) if (boundary(text, k) && add([0, k])) break;
  return pieces;
}

/** True when each piece, masked alone, is found in the masked whole. */
function partsNothing(text: string, masked: string, pieces: readonly Span[]): boolean {
  return pieces.every(([a, b]) => {
    const alone = maskForCut(text.slice(a, b)).trim();
    if (a === 0) return masked.trimStart().startsWith(alone);
    return b === text.length ? masked.trimEnd().endsWith(alone) : masked.includes(alone);
  });
}

/** `text` in at most `width` characters, with its start, its matched parts and its end. */
export function shownMatch(text: string, hits: readonly Span[], width: number): string {
  const pieces = choose(text, hits, width);
  const masked = maskForCut(text);
  if (masked === text || partsNothing(text, masked, pieces)) return render(text, pieces);
  // A hit is found again by the length of the masked text in front of it, never by a search.
  const moved = (at: number): number => Math.min(maskForCut(text.slice(0, at)).length, masked.length);
  const found = hits.map(([a, b]): Span => [moved(a), moved(b)]);
  return render(masked, choose(masked, found, width));
}

const joinSlots = (slots: readonly ShownSlot[], shown: (m: ShownMatchSource) => string): string =>
  slots.map((s) => `${s.label}"${s.matches.map(shown).join(" ")}"`).join(" | ");

/** The characters of the joined slots that are not an excerpt. */
const overhead = (slots: readonly ShownSlot[]): number => joinSlots(slots, () => "").length;

/** The matches that fit at SLOT_MIN each: the first of every family before a second one of any. */
function keptMatches(slots: readonly ShownSlot[], max: number): ShownSlot[] {
  const all = slots.flatMap((s) => s.matches);
  const first = all.filter((m, i) => all.findIndex((o) => o.family === m.family) === i);
  const ranked = [...first, ...all.filter((m) => !first.includes(m))];
  for (let n = ranked.length; ; n--) {
    const keep = new Set(ranked.slice(0, n));
    const kept = slots
      .map((s) => ({ label: s.label, matches: s.matches.filter((m) => keep.has(m)) }))
      .filter((s) => s.matches.length);
    if (n <= 1 || overhead(kept) + n * SLOT_MIN <= max) return kept;
  }
}

/**
 * The slots of a row joined into at most `max` characters. When they do not fit, the room is divided
 * between the excerpts and each is cut again, so the end of the joined text is never what gives way.
 */
export function fitShownSlots(
  slots: readonly ShownSlot[],
  max: number,
  lengthOf: (text: string) => number = (text) => text.length,
): string {
  const whole = joinSlots(slots, (m) => m.excerpt);
  if (lengthOf(whole) <= max) return whole;
  const kept = keptMatches(slots, max);
  const order = kept.flatMap((s) => s.matches).sort((a, b) => a.excerpt.length - b.excerpt.length);
  const cut = new Map<ShownMatchSource, string>();
  let room = max - overhead(kept);
  order.forEach((m, i) => {
    const width = Math.max(0, Math.floor(room / (order.length - i)));
    const shown = m.excerpt.length <= width ? m.excerpt : shownMatch(m.text, m.hits, width);
    cut.set(m, shown);
    room -= shown.length;
  });
  return joinSlots(kept, (m) => cut.get(m) ?? "");
}

/**
 * The matched text of a combined-log row and the URI shown beside it. `free` is the room the two share.
 * A row with several excerpts wants SLOT_FLOOR for each: the shown URI gives way for that (never below
 * URI_MIN), and nothing else does, so the record's own tags keep their room.
 */
export function fitMatchAndUri(
  slots: readonly ShownSlot[],
  free: number,
  uri: string,
): { match: string; matchMax: number; uri: string } {
  const count = slots.reduce((n, s) => n + s.matches.length, 0);
  const whole = joinSlots(slots, (m) => m.excerpt).length;
  const floor = Math.min(whole, SLOTS_CAP, overhead(slots) + count * SLOT_FLOOR);
  const room = Math.max(40, Math.min(SLOTS_CAP, free - uri.length));
  const given = Math.max(0, Math.min(floor - room, uri.length - URI_MIN));
  const matchMax = room + given;
  const match = slots.length ? fitShownSlots(slots, matchMax) : "";
  return { match, matchMax, uri: uri.slice(0, uri.length - given) };
}
