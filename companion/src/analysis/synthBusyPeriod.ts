import type { ForensicEvent } from "./stateTypes.js";
import { byEventTime } from "./forensicSort.js";

/**
 * The busiest period of suspicious activity, for the synthesis prompt budget (#3708).
 *
 * On a large cloud case the Critical/High rows overflow the prompt cap. The overflow ranking (severity,
 * then rarity, then earliest) favoured one-off build rows from days before the attack, so a dense
 * five-hour attack burst got a small share of the seats and its Medium identity rows (a password spray,
 * MFA interrupts) got none. This module finds that burst deterministically so the selector can give it
 * a guaranteed share and the analyst can see how the sent rows split around it.
 *
 * DEFINITION. Hourly buckets (UTC) of the dated Critical/High/Medium rows, one row = weight 1 (an
 * aggregate's `count` is ignored: it carries a span, not an hourly distribution). The peak bucket is
 * the busiest hour (earliest wins a tie); the period grows over contiguous neighbouring hours whose
 * weight is at least BUSY_EDGE_FRACTION of the peak. It is a burst only when it holds at least
 * BUSY_MIN_ROWS rows, some suspicious row lies outside it, and it spans at most half the hours
 * between the first and the last suspicious row. Otherwise there is no busy period and nothing
 * changes.
 *
 * Reads only the rows it is given — the scoped forensic timeline the prompt is built from, never the
 * super-timeline (CLAUDE.md §7). Pure.
 */

export interface BusyPeriod {
  /** Inclusive start, ms since epoch (the start of the first busy hour). */
  startMs: number;
  /** Exclusive end, ms since epoch (the end of the last busy hour). */
  endMs: number;
  start: string;
  end: string;
}

const HOUR_MS = 3_600_000;
/** A neighbouring hour belongs to the period when it holds at least this share of the peak hour. */
export const BUSY_EDGE_FRACTION = 0.1;
/** Fewer suspicious rows than this inside the period is not a burst worth a reserved share. */
export const BUSY_MIN_ROWS = 20;
/** Share of the anchor seats (after Critical rows) held for High rows inside the busy period. */
export const BUSY_ANCHOR_SHARE = 0.5;
/** Share of the whole prompt cap held for Medium rows inside the busy period. */
export const BUSY_MEDIUM_SHARE = 0.1;

const SUSPICIOUS = new Set(["Critical", "High", "Medium"]);

function eventMs(e: ForensicEvent): number {
  return Date.parse(e.timestamp);
}

/** The busiest period of Critical/High/Medium rows, or null when the activity has no clear burst. */
export function findBusyPeriod(events: readonly ForensicEvent[]): BusyPeriod | null {
  const buckets = new Map<number, number>();
  for (const e of events) {
    if (!SUSPICIOUS.has(e.severity)) continue;
    const ms = eventMs(e);
    if (Number.isNaN(ms)) continue;
    const hour = Math.floor(ms / HOUR_MS);
    buckets.set(hour, (buckets.get(hour) ?? 0) + 1);
  }
  if (buckets.size === 0) return null;
  const hours = [...buckets.keys()].sort((a, b) => a - b);
  let peak = hours[0];
  for (const h of hours) if ((buckets.get(h) ?? 0) > (buckets.get(peak) ?? 0)) peak = h;
  const floor = (buckets.get(peak) ?? 0) * BUSY_EDGE_FRACTION;
  const busy = (h: number): boolean => buckets.has(h) && (buckets.get(h) ?? 0) >= floor;
  let first = peak;
  let last = peak;
  while (busy(first - 1)) first--;
  while (busy(last + 1)) last++;

  let inside = 0;
  for (let h = first; h <= last; h++) inside += buckets.get(h) ?? 0;
  const total = [...buckets.values()].reduce((n, c) => n + c, 0);
  const spanHours = hours[hours.length - 1] - hours[0] + 1;
  const periodHours = last - first + 1;
  if (inside < BUSY_MIN_ROWS || inside === total || periodHours * 2 > spanHours) return null;
  const startMs = first * HOUR_MS;
  const endMs = (last + 1) * HOUR_MS;
  return { startMs, endMs, start: new Date(startMs).toISOString(), end: new Date(endMs).toISOString() };
}

/** Whether a row's timestamp falls inside the period. An undated row is never inside. */
export function inBusyPeriod(e: ForensicEvent, p: BusyPeriod): boolean {
  const ms = eventMs(e);
  return !Number.isNaN(ms) && ms >= p.startMs && ms < p.endMs;
}

/** Seats held for Medium rows inside the busy period at a cap of `max`. */
export function busyMediumCap(max: number): number {
  return max > 0 ? Math.floor(max * BUSY_MEDIUM_SHARE) : 0;
}

/** How many dated rows fall inside and outside the period (undated rows are neither). */
export function splitByBusyPeriod(
  rows: readonly ForensicEvent[],
  p: BusyPeriod,
): { inside: number; outside: number } {
  let inside = 0;
  let outside = 0;
  for (const e of rows) {
    if (Number.isNaN(eventMs(e))) continue;
    if (inBusyPeriod(e, p)) inside++;
    else outside++;
  }
  return { inside, outside };
}

/** An identity row: an authentication event or a failed operation (a spray, a lockout, an MFA stop). */
function isIdentityRow(e: ForensicEvent): boolean {
  return e.canonical?.event?.category === "authentication" || e.canonical?.event?.outcome === "failure";
}

/**
 * Medium rows inside the period that may take a reserved seat, best first: identity rows, then the
 * rarest, then the earliest, then id. Rows `taken` already holds are skipped.
 */
export function busyMediumRows(
  events: readonly ForensicEvent[],
  p: BusyPeriod,
  taken: ReadonlySet<string> | ReadonlyMap<string, unknown>,
  rarityOf?: (e: ForensicEvent) => number,
): ForensicEvent[] {
  return events
    .filter((e) => e.severity === "Medium" && !taken.has(e.id) && inBusyPeriod(e, p))
    .sort(
      (a, b) =>
        Number(isIdentityRow(b)) - Number(isIdentityRow(a)) ||
        (rarityOf ? rarityOf(b) - rarityOf(a) : 0) ||
        byEventTime(a, b) ||
        a.id.localeCompare(b.id),
    );
}

const isCritical = (e: ForensicEvent): boolean => e.severity === "Critical";

/**
 * The anchors to keep, at most `budget`, from anchors already in rank order (best first). Every
 * Critical keeps its rank at the front. Of the seats left after them, BUSY_ANCHOR_SHARE go first to
 * the best-ranked anchors inside the period; the rest follow the rank, so a share the period cannot
 * use rolls back to the rest of the case. Returns the anchors and the ids of the reserved ones.
 */
export function keepAnchorsWithBusyShare(
  ranked: readonly ForensicEvent[],
  p: BusyPeriod,
  budget: number,
): { anchors: ForensicEvent[]; reserved: ReadonlySet<string> } {
  if (budget <= 0) return { anchors: [], reserved: new Set() };
  const critical = ranked.filter(isCritical).slice(0, budget);
  const left = budget - critical.length;
  const rest = ranked.filter((e) => !isCritical(e));
  const share = Math.floor(left * BUSY_ANCHOR_SHARE);
  const first = rest.filter((e) => inBusyPeriod(e, p)).slice(0, share);
  const firstIds = new Set(first.map((e) => e.id));
  const fill = rest.filter((e) => !firstIds.has(e.id)).slice(0, left - first.length);
  // `reserved` is what a later seat swap must not take back: the Criticals and the period's share.
  return {
    anchors: [...critical, ...first, ...fill],
    reserved: new Set([...critical, ...first].map((e) => e.id)),
  };
}
