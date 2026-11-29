import type { AnonTokenCategory } from "./anonymize.js";
import { closesCardAt, opensCardAt } from "./anonCardEdges.js";

/**
 * A glued-IPv4 reading in the middle of a longer dotted run (#3073).
 *
 * The glued-IPv4 reader (#3058) has only a word boundary in front, so after a failed try it starts
 * again after any "." inside a run: in "<a>.10.0.0.5555" it read "10.0.0.5555", saved that slice (a
 * value that never stands alone in the text) and left the numbers in front of it in clear. The run
 * is now read as one value instead: when any four numbers of it read as an address that is masked,
 * the whole run is one token, forced and never saved. Anchoring the reader alone would leave those
 * runs in clear, so the reader still runs, anchored, and the old reading stays the last fallback.
 */

// Dotted numbers, not glued to a word, a token (or its delimiter), an address group or a set-aside
// address: those are the word reader's and the dotted-tail steps' own. A seeded call may have masked a
// saved address or dotted phone value in the run already: its IP, EXTIP or PHONE token is a part too,
// read as its value (#3097).
const PART = String.raw`(?:\d+|ANON_(?:IP|EXTIP|PHONE)_\d+)`;
export const MID_RUN_RE = new RegExp(
  String.raw`(?<![\w.:\u00B7\uE000])${PART}(?:\.${PART})+(?![\w\u00B7]|\.\d)`,
  "g",
);
const TOKEN_PART = /ANON_(?:IP|EXTIP|PHONE)_\d+/g;
const DOTTED = /^\d+(?:\.\d+)*$/;
// A last part the glued reader takes: four or more digits, or three over 255.
export const GLUED_LAST = /^(?:\d{4,}|25[6-9]|2[6-9]\d|[3-9]\d\d)$/;
// A long number in the run is a card or an ID shape, the other passes' (and #3058 read cards in it).
const LONG_PART = 7;

/** The address a glued last part is read as: cut to its longest octet (#3058). */
export function cutGluedLast(last: string): string {
  return last.slice(0, Number(last.slice(0, 3)) <= 255 ? 3 : 2);
}

/** Each four-number window's address reading, and whether its last part is a glued one. */
function windows(parts: readonly string[]): Array<{ ip: string; glued: boolean }> {
  const out: Array<{ ip: string; glued: boolean }> = [];
  for (let i = 0; i + 4 <= parts.length; i++) {
    const [a, b, c, last] = parts.slice(i, i + 4);
    const glued = GLUED_LAST.test(last);
    const ok = [a, b, c].every((p) => p.length <= 3) && (glued || last.length <= 3);
    out.push({ ip: ok ? `${a}.${b}.${c}.${glued ? cutGluedLast(last) : last}` : "", glued: ok && glued });
  }
  return out;
}

/**
 * The category a dotted run is masked under as one value, or null to leave it to the passes after:
 * only a run the glued reader would read in the middle (its first four numbers are neither a glued
 * reading nor an address the IPv4 pass masks, a later four are a glued reading), and only when one of
 * its readings is masked. A suppressed reading keeps it as is. A first address masked only because
 * public masking is on does not hand the run to the IPv4 pass (#3097).
 */
export function readMidRun(
  run: string,
  category: (ip: string) => AnonTokenCategory | null,
  suppressed: ReadonlySet<string>,
): AnonTokenCategory | null {
  const parts = run.split(".");
  if (parts.some((p) => p.length >= LONG_PART)) return null;
  const reads = windows(parts);
  // A run whose first four numbers the IPv4 pass masks (or the glued reader reads) is that pass's.
  if (reads[0].glued || !reads.slice(1).some((w) => w.glued)) return null;
  const first = category(reads[0].ip);
  // A first address masked only because public masking is on: the run is read as masking off reads
  // it, so turning masking on never masks less (#3097).
  if (first === "EXTIP")
    return readMidRun(run, (ip) => (category(ip) === "EXTIP" ? null : category(ip)), suppressed);
  if (first) return null;
  const ips = reads.map((w) => w.ip).filter(Boolean);
  if (ips.some((ip) => suppressed.has(ip))) return null;
  const cats = ips.map(category).filter((c): c is AnonTokenCategory => c !== null);
  return cats.includes("IP") ? "IP" : (cats[0] ?? null);
}

/** What `maskMidRuns` needs from the tail joiner. */
export interface MidRunMinter {
  readonly ipv4Category: (ip: string) => AnonTokenCategory | null;
  readonly suppressed: ReadonlySet<string>;
  /** Whether a phone number starts in the run and runs on into `next`: the run is then left as before. */
  readonly crosses: (run: string, next: string) => boolean;
  /** The run's token, forced and never saved, with the addresses the IPv4 pass reads in it minted. */
  readonly whole: (cat: AnonTokenCategory, run: string) => string;
  readonly ended: (out: string, value: string, start: number, end: number, text: string) => string;
  /** A token's value: a saved address a seeded call masked inside the run is read back. */
  readonly real: (token: string) => string | undefined;
  /** The CARD category on: a run that opens or closes with a group of a grouped card is the card
   * pass's, which reads the card whole (#3092). */
  readonly cards?: boolean;
}

const NEXT = 32; // how far a phone number after the run is read

/**
 * Mask each dotted run `readMidRun` reads as one value, before the IPv4 pass reads inside it. A saved
 * address a seeded call masked in the run is read as its value, or it would cut the run where a call
 * without saved values masks it whole.
 */
export function maskMidRuns(text: string, d: MidRunMinter): string {
  return text.replace(MID_RUN_RE, (seen: string, at: number) => {
    const end = at + seen.length;
    const run = seen.replace(TOKEN_PART, (tok) => d.real(tok) ?? tok);
    if (!DOTTED.test(run) || run.split(".").length < 5) return seen;
    if (d.cards && (opensCardAt(text, end) || closesCardAt(text, at))) return seen;
    const cat = readMidRun(run, d.ipv4Category, d.suppressed);
    if (!cat || d.crosses(run, text.slice(end, end + NEXT))) return seen;
    return d.ended(d.whole(cat, run), seen, at, end, text);
  });
}

// #3099: an address whose last group is four hex characters ending in digits, and the dotted numbers
// after a glued reading: the short ones first, then every one.
const HEX4_DIGITS = /:(?=[0-9a-f]{4}$)[0-9a-f]*?(\d{1,3})$/i;
const SHORT_TAIL = /^(?:\.\d{1,3}(?!\d))*/;
const FULL_TAIL = /^(?:\.\d+)*/;
const DOTTED_QUAD = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/**
 * The address scan reads a four-hex last group, so it takes the first digits of an IPv4 glued after
 * it. Which digits open the IPv4 cannot be told: when the glued reading is not internal and one made
 * with one to three of those digits is masked, the head, the IPv4 and the dotted numbers after it are
 * one value (#3078 masks the word reader's glued digits the same way). The numbers taken: up to a
 * phone number that crosses them (`phoneAt`: where it starts, or -1) and starts in the IPv4's last
 * number or after it, else every one (one that starts earlier is not a phone number, as #3018 reads a
 * plain IPv4). null: no such reading (the glued join).
 */
export function hexBorrowTail(
  value: string,
  ip: string,
  next: string,
  category: (ip: string) => AnonTokenCategory | null,
  phoneAt: (seg: string, rest: string) => number,
): string | null {
  const digits = HEX4_DIGITS.exec(value)?.[1];
  if (!digits || category(ip) === "IP") return null;
  const [first, ...rest] = ip.split(".");
  const reads = [1, 2, 3]
    .filter((k) => k <= digits.length)
    .map((k) => [digits.slice(-k) + first, ...rest].join("."))
    .some((r) => DOTTED_QUAD.test(r) && category(r) !== null);
  if (!reads) return null;
  const short = SHORT_TAIL.exec(next)?.[0] ?? "";
  const split = phoneAt(ip + short, next.slice(short.length)) > ip.lastIndexOf(".");
  return split ? short : (FULL_TAIL.exec(next)?.[0] ?? "");
}
