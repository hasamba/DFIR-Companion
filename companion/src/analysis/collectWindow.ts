// The UTC window a collection directive asks for (#3231). A collect request names a period — the one
// the question or hypothesis it serves is about — and a later import satisfies it only for the part of
// that period its evidence covers. PURE — no I/O.
//
// Coverage rule (first slice): each import (event id `<seq>e<n>`) covers [earliest, latest] of ITS
// matching forensic-timeline rows; the imports' spans are unioned and what is left of the window is
// missing. Info rows never reach the forensic timeline, so a span can UNDER-state what an export held:
// the error keeps a request open, never closes one wrongly. A span is read as continuous — a file import
// records no bounds of its own to say otherwise. Gaps under a minute are rounding and are ignored.

export interface CollectWindow {
  windowStart?: string; // ISO-8601 UTC
  windowEnd?: string;
}

export interface UtcRange {
  from: string; // ISO-8601 UTC
  to: string;
}

/** A matching row's import sequence and time — all the coverage math needs. */
export interface CoverageRow {
  seq: number;
  timestamp: string;
}

const ROUNDING_MS = 60_000;
const HAS_ZONE = /(?:z|[+-]\d{2}:?\d{2})$/i;

/** Epoch ms for a timestamp; one with no zone is read as UTC (the product is UTC throughout). */
export function utcMs(value: string | undefined): number | undefined {
  const raw = (value ?? "").trim();
  if (!raw) return undefined;
  const iso = raw.replace(" ", "T");
  const ms = Date.parse(HAS_ZONE.test(iso) ? iso : `${iso}Z`);
  return Number.isFinite(ms) ? ms : undefined;
}

/** Both bounds as UTC ISO when both parse and start < end; otherwise no window (the directive stays). */
export function cleanCollectWindow(start: string | undefined, end: string | undefined): CollectWindow {
  const s = utcMs(start);
  const e = utcMs(end);
  if (s === undefined || e === undefined || s >= e) return {};
  return { windowStart: new Date(s).toISOString(), windowEnd: new Date(e).toISOString() };
}

export function hasWindow(w: CollectWindow | undefined): w is Required<CollectWindow> {
  return !!w?.windowStart && !!w.windowEnd;
}

const day = (iso: string): string => iso.slice(0, 10);
const hm = (iso: string): string => iso.slice(11, 16);

/** "2026-11-02 08:00–18:00 UTC", or both dates when the range crosses midnight. */
export function formatUtcRange(from: string, to: string): string {
  return day(from) === day(to)
    ? `${day(from)} ${hm(from)}–${hm(to)} UTC`
    : `${day(from)} ${hm(from)} – ${day(to)} ${hm(to)} UTC`;
}

/** A missing piece, short when it sits inside the window's own day ("16:00–18:00 UTC"). */
export function formatMissingRange(r: UtcRange, w: Required<CollectWindow>): string {
  const sameDay = day(w.windowStart) === day(w.windowEnd) && day(r.from) === day(r.to);
  return sameDay ? `${hm(r.from)}–${hm(r.to)} UTC` : formatUtcRange(r.from, r.to);
}

function importSpans(rows: readonly CoverageRow[]): [number, number][] {
  const bySeq = new Map<number, [number, number]>();
  for (const r of rows) {
    const t = utcMs(r.timestamp);
    if (t === undefined) continue;
    const span = bySeq.get(r.seq);
    bySeq.set(r.seq, span ? [Math.min(span[0], t), Math.max(span[1], t)] : [t, t]);
  }
  return [...bySeq.values()].sort((a, b) => a[0] - b[0]);
}

/** The parts of `w` the rows' import spans do not cover, earliest first. [] = fully covered. */
export function missingWindowRanges(w: Required<CollectWindow>, rows: readonly CoverageRow[]): UtcRange[] {
  const start = utcMs(w.windowStart)!;
  const end = utcMs(w.windowEnd)!;
  const out: UtcRange[] = [];
  let cursor = start;
  const gap = (a: number, b: number): void => {
    if (b - a >= ROUNDING_MS) out.push({ from: new Date(a).toISOString(), to: new Date(b).toISOString() });
  };
  for (const [s, e] of importSpans(rows)) {
    if (e < cursor) continue;
    if (s > end) break;
    if (s > cursor) gap(cursor, s);
    cursor = Math.max(cursor, e);
  }
  if (cursor < end) gap(cursor, end);
  return out;
}

/**
 * The window a re-emitted request keeps. The original wins when the new one is absent or lies inside
 * it — a request must not shrink its own window to the period a short export happened to cover. A
 * window that reaches outside the original is a different period and is taken as given.
 */
export function carriedWindow(next: CollectWindow, prev: CollectWindow | undefined): CollectWindow {
  if (!hasWindow(prev))
    return hasWindow(next) ? { windowStart: next.windowStart, windowEnd: next.windowEnd } : {};
  if (!hasWindow(next)) return { windowStart: prev.windowStart, windowEnd: prev.windowEnd };
  const inside =
    utcMs(next.windowStart)! >= utcMs(prev.windowStart)! && utcMs(next.windowEnd)! <= utcMs(prev.windowEnd)!;
  return inside
    ? { windowStart: prev.windowStart, windowEnd: prev.windowEnd }
    : { windowStart: next.windowStart, windowEnd: next.windowEnd };
}
