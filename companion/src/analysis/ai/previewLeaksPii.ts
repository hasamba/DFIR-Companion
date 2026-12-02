import { israeliIdValid } from "../anonChecksums.js";
import { NATID_RE, replaceCards } from "../anonPiiPatterns.js";
import { replacePhones } from "../anonPhonePass.js";

/**
 * Card, phone and national-ID spans for the AI preview's "possible leak" marks (#3213). Each one is
 * found by the anonymizer's OWN pass over the masked text — the same reader, retries and glued
 * shapes — so a mark means "the masking detector would have masked this, and it went out in clear".
 * No regex of its own: a shape the mask does not read is not marked either.
 */
export type PiiKind = "card" | "phone" | "natid";

export interface PiiSpan {
  readonly start: number;
  readonly end: number;
}

// A sentinel token per value the reader would mint. The readers skip every ANON_* token, so a sentinel
// is never read again; a spelling already in the text (a saved token, a literal) is never minted, so
// each sentinel found in the output is one this pass made.
const SENTINEL_BASE = 900_000_000;
const NO_NAMES: ReadonlySet<string> = new Set();

/** Run a minting pass with sentinel tokens, then map each sentinel back to its span in `text`. */
function spansOf(text: string, category: string, pass: (t: string, mint: (m: string) => string) => string) {
  const minted = new Map<string, string>();
  let next = SENTINEL_BASE;
  const mint = (m: string): string => {
    let token = `ANON_${category}_${next++}`;
    while (text.includes(token)) token = `ANON_${category}_${next++}`;
    minted.set(token, m);
    return token;
  };
  const out = pass(text, mint);
  if (minted.size === 0) return [];
  const spans: PiiSpan[] = [];
  let shift = 0;
  for (const hit of out.matchAll(new RegExp(`ANON_${category}_9\\d{8}(?!\\d)`, "g"))) {
    const value = minted.get(hit[0]);
    if (value === undefined) continue;
    const start = hit.index - shift;
    spans.push({ start, end: start + value.length });
    shift += hit[0].length - value.length;
  }
  return spans;
}

const cardSpans = (text: string) => spansOf(text, "CARD", (t, mint) => replaceCards(t, mint));
const phoneSpans = (text: string) =>
  spansOf(text, "PHONE", (t, mint) => replacePhones(t, mint, true, NO_NAMES));

function natidSpans(text: string): PiiSpan[] {
  const out: PiiSpan[] = [];
  for (const hit of text.matchAll(new RegExp(NATID_RE.source, "g")))
    if (israeliIdValid(hit[0])) out.push({ start: hit.index, end: hit.index + hit[0].length });
  return out;
}

// The Jev panes are JSON: a line break or tab inside a value is the two characters `\n`, whose letter
// glues onto a number that started a line and hides it from the readers' word boundaries. The masker
// read the value before it was serialized, so the scan reads each escape as two spaces (same length,
// so offsets hold). An escaped backslash is matched first, so `\\n` stays a backslash and a letter.
const JSON_ESCAPE = /\\(?:\\|[ntr])/g;
const unescapeLayout = (text: string) => text.replace(JSON_ESCAPE, (m) => (m === "\\\\" ? m : "  "));

/** Spans of `kind` in `text` that the anonymizer's pass for that category would have masked. */
export function piiSpans(text: string, kind: PiiKind): PiiSpan[] {
  const view = unescapeLayout(text);
  if (kind === "card") return cardSpans(view);
  if (kind === "phone") return phoneSpans(view);
  return natidSpans(view);
}
