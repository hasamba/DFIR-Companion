// A private key printed to a log is one row per line, and no body row holds the BEGIN line that the
// masking knows a key by (#4277). The rows of a case give that context: these functions collect the key
// lines from the rows and hide them in text on its way to the AI. Stored rows are never changed. Pure.

import { KEY_BEGIN, PUTTY_KEY_BEGIN, SECRET_PLACEHOLDER } from "./anonSecrets.js";
import type { ForensicEvent } from "./stateTypes.js";

/** A key line can reach the case this long after the first line of its key. */
const WINDOW_MS = 60_000;
/** The line widths of PEM and PuTTY (64), OpenSSH (70) and PGP or MIME (76). */
const FULL_WIDTHS: readonly number[] = [64, 70, 76];
/** A shorter last line than this is left: a shorter run could be an ordinary word of the same program. */
const SHORT_MIN = 16;

const HINT = /PRIVATE KEY|Private-Lines:/;
const BEGIN = new RegExp(`${KEY_BEGIN}|${PUTTY_KEY_BEGIN}`);
const END_MARK = "-{4,5} ?END [A-Z0-9 ]{0,32}PRIVATE KEY(?: BLOCK)?(?: ?-{4,5})?";
const HOLDS_END = new RegExp(`${END_MARK}|Private-MAC:`);
const LAST_MARK = new RegExp(`${END_MARK}|Private-MAC: [0-9a-f]+`, "g");
const RUN = /[A-Za-z0-9+/]+={0,2}/g;

interface Span {
  readonly from: number;
  readonly to: number;
}

const hostOf = (e: ForensicEvent): string => (e.asset ?? "").trim().toLowerCase();

/** When a row happened; a folded row covers its first to its last time. An undated row has NaN. */
function spanOf(e: ForensicEvent): Span {
  const from = Date.parse(e.timestamp);
  const end = Date.parse(e.endTimestamp ?? "");
  return { from, to: Number.isFinite(end) ? Math.max(from, end) : from };
}

/** Base64 as random bytes make it: not a word, and not a hash in hex. */
const looksRandom = (run: string): boolean => /[a-z]/.test(run) && /[A-Z]/.test(run) && /[0-9+/=]/.test(run);

/** By host, the times at which the lines of a key can follow its first line. */
function keyWindows(events: readonly ForensicEvent[]): Map<string, Span[]> {
  const windows = new Map<string, Span[]>();
  for (const e of events) {
    const text = e.description;
    if (!HINT.test(text) || !BEGIN.test(text) || HOLDS_END.test(text)) continue;
    const { from, to } = spanOf(e);
    const list = windows.get(hostOf(e)) ?? [];
    windows.set(hostOf(e), list);
    list.push({ from, to: to + WINDOW_MS });
  }
  return windows;
}

/** An undated first line covers only the undated rows of its host. */
function inWindow(e: ForensicEvent, windows: Map<string, Span[]>): boolean {
  const { from, to } = spanOf(e);
  return (windows.get(hostOf(e)) ?? []).some((w) =>
    Number.isFinite(w.from) ? from <= w.to && to >= w.from : !Number.isFinite(from),
  );
}

/** The full key lines one program printed on one host: rows with the same text around the line. */
interface Source {
  readonly widths: ReadonlySet<number>;
  readonly from: number;
}

/** The text a row has around one part of it: the same for every row of one program on one host. */
const around = (e: ForensicEvent, at: number, length: number): string =>
  JSON.stringify([hostOf(e), e.description.slice(0, at), e.description.slice(at + length)]);

/** By source, the time of its last END row. */
function keyEnds(rows: readonly ForensicEvent[]): Map<string, number> {
  const ends = new Map<string, number>();
  for (const e of rows) {
    if (!HINT.test(e.description) && !e.description.includes("Private-MAC")) continue;
    for (const match of e.description.matchAll(LAST_MARK)) {
      const id = around(e, match.index, match[0].length);
      const { to } = spanOf(e);
      ends.set(id, Math.max(ends.get(id) ?? to, to));
    }
  }
  return ends;
}

/** A run that can be the shorter last line of a key whose full lines have one of these widths. */
const isShortLine = (run: string, widths: ReadonlySet<number>): boolean =>
  run.length >= SHORT_MIN &&
  looksRandom(run) &&
  [...widths].some((width) => run.length < width && run.length % (width % 4 === 0 ? 4 : 2) === 0);

/** The shorter last lines: a row shaped like a full key line, before an END row shaped so too. */
function lastLines(rows: readonly ForensicEvent[], sources: ReadonlyMap<string, Source>): string[] {
  const ends = keyEnds(rows);
  if (!ends.size) return [];
  return rows.flatMap((e) =>
    [...e.description.matchAll(RUN)].flatMap((match) => {
      const run = match[0];
      if (run.length < SHORT_MIN) return [];
      const id = around(e, match.index, run.length);
      const source = sources.get(id);
      const end = ends.get(id);
      // An undated row passes the time checks: inWindow already held it to the undated first line.
      const { from } = spanOf(e);
      const inKey = source && end !== undefined && !(from < source.from) && !(from > end);
      return inKey && isShortLine(run, source.widths) ? [run] : [];
    }),
  );
}

/** The key lines the rows hold: those of the same host within a minute after a key's first line. */
export function keyRowValues(events: readonly ForensicEvent[]): string[] {
  const windows = keyWindows(events);
  if (!windows.size) return [];
  const rows = events.filter((e) => inWindow(e, windows));
  const values = new Set<string>();
  const sources = new Map<string, Source>();
  for (const e of rows) {
    for (const match of e.description.matchAll(RUN)) {
      const run = match[0];
      if (!FULL_WIDTHS.includes(run.length) || !looksRandom(run)) continue;
      values.add(run);
      const id = around(e, match.index, run.length);
      const known = sources.get(id);
      const { from } = spanOf(e);
      const widths = new Set(known?.widths).add(run.length);
      sources.set(id, { widths, from: Math.min(known?.from ?? from, from) });
    }
  }
  for (const line of lastLines(rows, sources)) values.add(line);
  return [...values];
}

/** Replaces each full-width value inside a run that has more text glued to it. */
function hideGlued(run: string, values: ReadonlySet<string>): string {
  let out = "";
  let copied = 0;
  for (let at = 0; at < run.length; at++) {
    const width = FULL_WIDTHS.find((w) => values.has(run.slice(at, at + w)));
    if (!width) continue;
    out += run.slice(copied, at) + SECRET_PLACEHOLDER;
    copied = at + width;
    at = copied - 1;
  }
  return out + run.slice(copied);
}

/** Hides the key lines of these rows in a text. null when the rows hold none. */
export function keyRowMasker(events: readonly ForensicEvent[]): ((text: string) => string) | null {
  const values = new Set(keyRowValues(events));
  if (!values.size) return null;
  return (text) =>
    text.replace(RUN, (run) => {
      if (values.has(run)) return SECRET_PLACEHOLDER;
      return run.length > FULL_WIDTHS[0] ? hideGlued(run, values) : run;
    });
}
