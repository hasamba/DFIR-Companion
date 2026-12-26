import type { ForensicEvent } from "./stateTypes.js";
import { byEventTime } from "./forensicSort.js";
import { hasCloudProvenance } from "./cloudOnlyCase.js";
import { withoutCollectionTimeRows } from "./collectionTimeRows.js";
import { SPREAD_ANCHOR_SHARE, spreadRows, type HourSpread } from "./synthHourSpread.js";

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
 * CLOUD CASES (#3828). One setup account's thousands of High build operations made the lab build the
 * peak, and the 10% edge then grew the period over the whole build afternoon into the attack. When any
 * suspicious row is a cloud row naming an account or source address, each account (or, for a row
 * naming none, each source address) counts at most BUSY_IDENTITY_HOUR_CAP rows an hour (a row naming
 * neither still weighs 1), and a neighbouring hour must keep BUSY_IDENTITY_EDGE_FRACTION of the peak.
 * A setup account's flood weighs as much as one busy attacker, and an attack touching several accounts
 * outweighs it. Known limit: a one-account attack and a one-account build weigh the same. A case with
 * no such row (an endpoint case) is measured exactly as before. BUSY_MIN_ROWS and the half-span test
 * always count rows and hours.
 *
 * Rows dated at collection (snapshots, the collector's own transcript) are not measured (#4007).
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
  /** Why these hours, in the analyst's words, for the run warning (#3828); findBusyPeriod always sets it. */
  reason?: string;
}

const HOUR_MS = 3_600_000;
/** A neighbouring hour belongs to the period when it holds at least this share of the peak hour. */
export const BUSY_EDGE_FRACTION = 0.1;
/** On a cloud case, one account (or one address, on a row naming no account) counts at most this
 * many rows an hour. */
export const BUSY_IDENTITY_HOUR_CAP = 10;
/** On a cloud case, a neighbouring hour belongs when it keeps this share of the peak hour's weight. */
export const BUSY_IDENTITY_EDGE_FRACTION = 0.5;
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

const lower = (s: string | undefined): string => (s ?? "").trim().toLowerCase();

/**
 * The account a cloud row names, or its source address when it names none, else null (#3828). The
 * account wins so a setup account writing from several addresses still counts as one.
 */
function cloudIdentity(e: ForensicEvent): string | null {
  if (!hasCloudProvenance(e) && !e.canonical?.cloud) return null;
  const c = e.canonical;
  const account = lower(c?.actor?.name || c?.account?.name || c?.cloud?.principalId || c?.actor?.id);
  const address = lower(c?.network?.source?.address);
  if (account) return `account:${account}`;
  return address ? `address:${address}` : null;
}

interface Hour {
  rows: number;
  anonymous: number;
  identities: Map<string, number>;
}

const REASON_BY_ROWS = "the densest hours of suspicious rows; hours under a tenth of the peak are left out";
const REASON_BY_IDENTITY = `the densest hours of suspicious rows, one account counting at most ${BUSY_IDENTITY_HOUR_CAP} rows an hour; hours under half the peak are left out`;

/** Hourly buckets of the dated Critical/High/Medium rows, and whether any is a cloud identity row. */
function hourBuckets(events: readonly ForensicEvent[]): { buckets: Map<number, Hour>; byIdentity: boolean } {
  const buckets = new Map<number, Hour>();
  let byIdentity = false;
  for (const e of withoutCollectionTimeRows(events)) {
    if (!SUSPICIOUS.has(e.severity)) continue;
    const ms = eventMs(e);
    if (Number.isNaN(ms)) continue;
    const hour = Math.floor(ms / HOUR_MS);
    const b = buckets.get(hour) ?? { rows: 0, anonymous: 0, identities: new Map<string, number>() };
    buckets.set(hour, b);
    b.rows++;
    const id = cloudIdentity(e);
    if (id === null) b.anonymous++;
    else {
      b.identities.set(id, (b.identities.get(id) ?? 0) + 1);
      byIdentity = true;
    }
  }
  return { buckets, byIdentity };
}

interface Burst {
  period: BusyPeriod;
  periodHours: number;
  /** Suspicious rows inside the period, and in the whole case. */
  inside: number;
  total: number;
  /** Hours from the first to the last suspicious row. */
  spanHours: number;
}

/** The contiguous busy hours around the peak hour, before the "is it a burst" tests. */
function densestHours(events: readonly ForensicEvent[]): Burst | null {
  const { buckets, byIdentity } = hourBuckets(events);
  if (buckets.size === 0) return null;
  const weight = (h: number): number => {
    const b = buckets.get(h);
    if (!b) return 0;
    if (!byIdentity) return b.rows;
    let w = b.anonymous;
    for (const n of b.identities.values()) w += Math.min(n, BUSY_IDENTITY_HOUR_CAP);
    return w;
  };
  const hours = [...buckets.keys()].sort((a, b) => a - b);
  let peak = hours[0];
  for (const h of hours) if (weight(h) > weight(peak)) peak = h;
  const floor = weight(peak) * (byIdentity ? BUSY_IDENTITY_EDGE_FRACTION : BUSY_EDGE_FRACTION);
  const busy = (h: number): boolean => buckets.has(h) && weight(h) >= floor;
  let first = peak;
  let last = peak;
  while (busy(first - 1)) first--;
  while (busy(last + 1)) last++;

  let inside = 0;
  for (let h = first; h <= last; h++) inside += buckets.get(h)?.rows ?? 0;
  let total = 0;
  for (const b of buckets.values()) total += b.rows;
  const startMs = first * HOUR_MS;
  const endMs = (last + 1) * HOUR_MS;
  return {
    period: {
      startMs,
      endMs,
      start: new Date(startMs).toISOString(),
      end: new Date(endMs).toISOString(),
      reason: byIdentity ? REASON_BY_IDENTITY : REASON_BY_ROWS,
    },
    periodHours: last - first + 1,
    inside,
    total,
    spanHours: hours[hours.length - 1] - hours[0] + 1,
  };
}

/** The busiest period of Critical/High/Medium rows, or null when the activity has no clear burst. */
export function findBusyPeriod(events: readonly ForensicEvent[]): BusyPeriod | null {
  const b = densestHours(events);
  if (!b || b.inside < BUSY_MIN_ROWS || b.inside === b.total || b.periodHours * 2 > b.spanHours) return null;
  return b.period;
}

/** Hours from the first to the last dated row of any severity. */
function datedSpanHours(events: readonly ForensicEvent[]): number {
  let lo = Infinity;
  let hi = -Infinity;
  for (const e of withoutCollectionTimeRows(events)) {
    const ms = eventMs(e);
    if (Number.isNaN(ms)) continue;
    lo = Math.min(lo, ms);
    hi = Math.max(hi, ms);
  }
  return hi < lo ? 0 : Math.floor(hi / HOUR_MS) - Math.floor(lo / HOUR_MS) + 1;
}

/**
 * The period whose Medium rows outrank out-of-period Low rows (#4041): the busiest period, or, when
 * every suspicious row sits in one burst (so findBusyPeriod has nothing to compare it with), that
 * burst, if the lower-graded rows make the case span at least twice as long. Null otherwise.
 */
export function findPriorityWindow(events: readonly ForensicEvent[]): BusyPeriod | null {
  const busy = findBusyPeriod(events);
  if (busy) return busy;
  const b = densestHours(events);
  if (!b || b.inside < BUSY_MIN_ROWS || b.inside !== b.total) return null;
  return b.periodHours * 2 <= datedSpanHours(events) ? b.period : null;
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
  inside: (e: ForensicEvent) => boolean = (e) => inBusyPeriod(e, p),
): ForensicEvent[] {
  return events
    .filter((e) => e.severity === "Medium" && !taken.has(e.id) && inside(e))
    .sort(
      (a, b) =>
        Number(isIdentityRow(b)) - Number(isIdentityRow(a)) ||
        (rarityOf ? rarityOf(b) - rarityOf(a) : 0) ||
        byEventTime(a, b) ||
        a.id.localeCompare(b.id),
    );
}

/** The anchors kept in an overflow, and the ids a later seat swap must not take back. */
export interface KeptAnchors {
  anchors: ForensicEvent[];
  reserved: ReadonlySet<string>;
}

const isCritical = (e: ForensicEvent): boolean => e.severity === "Critical";

/**
 * The anchors to keep, at most `budget`, from anchors already in rank order (best first). Every
 * Critical keeps its rank at the front. Of the seats left after them, BUSY_ANCHOR_SHARE go first to
 * the best-ranked anchors inside the period; the rest follow the rank, so a share the period cannot
 * use rolls back to the rest of the case. Returns the anchors and the ids of the reserved ones.
 *
 * With a `spread` (#4148), up to SPREAD_ANCHOR_SHARE of the seats after the Criticals then go to High
 * rows of the hours nothing above shows, before the rank fills the rest. Those are reserved too. With
 * no period (`p` null) only the spread rows are: a repeated Critical may still give way to a cloud
 * operation, as it did before.
 */
export function keepAnchorsWithBusyShare(
  ranked: readonly ForensicEvent[],
  p: BusyPeriod | null,
  budget: number,
  spread?: HourSpread,
): KeptAnchors {
  if (budget <= 0) return { anchors: [], reserved: new Set() };
  const critical = ranked.filter(isCritical).slice(0, budget);
  const left = budget - critical.length;
  const rest = ranked.filter((e) => !isCritical(e));
  const share = Math.floor(left * BUSY_ANCHOR_SHARE);
  const first = p ? rest.filter((e) => inBusyPeriod(e, p)).slice(0, share) : [];
  const held = [...critical, ...first];
  const spreadSeats = Math.floor(left * SPREAD_ANCHOR_SHARE);
  const extra = spread ? spreadRows(rest, held, spreadSeats, spread) : [];
  const taken = new Set([...first, ...extra].map((e) => e.id));
  const fill = rest.filter((e) => !taken.has(e.id)).slice(0, left - taken.size);
  return {
    anchors: [...held, ...extra, ...fill],
    reserved: new Set([...(p ? held : []), ...extra].map((e) => e.id)),
  };
}
