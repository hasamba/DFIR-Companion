import type { ForensicEvent } from "./stateTypes.js";
import { withoutCollectionTimeRows } from "./collectionTimeRows.js";
import { tacticForTechniques } from "./mitreTactics.js";

/**
 * A line for every hour that has a High row (#4148).
 *
 * When the Critical/High rows overflow the prompt cap, the rank (severity, rarity, earliest) and the
 * busiest period's share left later hours with no line at all: on a long attack the model never read
 * whole phases. This module picks a bounded number of extra rows for the hours nothing else shows.
 *
 * Seats are dealt one per hour per round, earliest hour first: first one row for each hour not shown,
 * then, while seats remain, one row for each host an hour does not show yet. There is no floor per
 * hour-and-host pair, because that can exceed the cap. The kind of action only chooses WHICH row of a
 * host is taken. When more hours are missing than there are seats, the period widens until it fits, so
 * a very long case is covered per day or week instead of by its first hours only.
 *
 * Undated rows and rows dated at collection (#4007) say nothing about when, so they earn no hour.
 * Reads only the rows it is given, the scoped forensic timeline (CLAUDE.md §7). Pure.
 */

/** Share of the anchor seats left after the Critical rows that may go to hours nothing else shows. */
export const SPREAD_ANCHOR_SHARE = 0.25;

const HOUR_MS = 3_600_000;
/** Period widths in hours, narrowest first: 1 h to 8 h, a day, 3 days, a week, 30 days, 1 and 10 years. */
const PERIOD_HOURS = [1, 2, 4, 8, 24, 72, 168, 720, 8_760, 87_600] as const;

/** One time and host a prompt row stands for. */
export interface SpreadMoment {
  ms: number;
  host: string;
}

export interface HourSpread {
  /** The Critical/High moments a row stands for, its own first. Empty: the row earns no hour. */
  momentsOf: (e: ForensicEvent) => readonly SpreadMoment[];
  /** The kind of action a row shows: its ATT&CK tactic, else its event category. */
  kindOf: (e: ForensicEvent) => string;
  /** Rows the prompt shows outside this selection (pinned): an hour they show needs no other line. */
  shown?: readonly ForensicEvent[];
}

const isSevere = (e: ForensicEvent): boolean => e.severity === "Critical" || e.severity === "High";

/** Remembers one answer per row: the selection runs again each time the prompt is cut to size. */
function cachedById<T>(read: (e: ForensicEvent) => T): (e: ForensicEvent) => T {
  const cache = new Map<string, T>();
  return (e) => {
    const known = cache.get(e.id);
    if (known !== undefined) return known;
    const value = read(e);
    cache.set(e.id, value);
    return value;
  };
}

/** Reads the moments of each pool row off the scoped timeline, a grouped row's from its members. */
export function hourSpread(input: {
  events: readonly ForensicEvent[];
  membersOf: ReadonlyMap<string, readonly string[]>;
  hostOf: (raw: string) => string;
  /** The row that is sent in place of this one (a completion row's start row), if any. */
  seatedAs?: (id: string) => string | undefined;
}): HourSpread {
  const { events, membersOf, hostOf, seatedAs } = input;
  const byId = new Map(
    withoutCollectionTimeRows(events)
      .filter((e) => isSevere(e) && !Number.isNaN(Date.parse(e.timestamp)))
      .map((e) => [e.id, e] as const),
  );
  const read = (id: string): SpreadMoment[] => {
    const sentAs = seatedAs?.(id);
    // The row sent instead already counts this one as a member.
    if (!byId.has(id) || (sentAs !== undefined && byId.has(sentAs))) return [];
    const unique = new Map<string, SpreadMoment>();
    for (const member of [id, ...(membersOf.get(id) ?? [])]) {
      const e = byId.get(member);
      if (!e) continue;
      const moment = { ms: Date.parse(e.timestamp), host: e.asset ? hostOf(e.asset) : "" };
      const key = `${Math.floor(moment.ms / HOUR_MS)}|${moment.host}`;
      if (!unique.has(key)) unique.set(key, moment);
    }
    return [...unique.values()];
  };
  return {
    momentsOf: cachedById((e) => read(e.id)),
    kindOf: cachedById(
      (e) =>
        tacticForTechniques(e.mitreTechniques ?? [], e.description) ?? e.canonical?.event?.category ?? "",
    ),
  };
}

interface Cell {
  period: number;
  host: string;
}

/**
 * The periods and hosts a row shows. A row shows the period it starts in. A grouped row also shows a
 * period only its members reach (its line prints the time span), unless some row starts there: that
 * period then needs a line of its own.
 */
function cellReader(
  pool: readonly ForensicEvent[],
  spread: HourSpread,
  hours: number,
): (e: ForensicEvent) => Cell[] {
  const periodOf = (ms: number): number => Math.floor(ms / (HOUR_MS * hours));
  const starts = new Set<number>();
  for (const e of pool) {
    const [first] = spread.momentsOf(e);
    if (first) starts.add(periodOf(first.ms));
  }
  return cachedById((e) => {
    const moments = spread.momentsOf(e);
    if (!moments.length) return [];
    const own = periodOf(moments[0].ms);
    return moments
      .map((m) => ({ period: periodOf(m.ms), host: m.host }))
      .filter((c) => c.period === own || !starts.has(c.period));
  });
}

/** What the picked and held rows already show of each period. */
class Coverage {
  private readonly periods = new Map<number, { hosts: Set<string>; kinds: Set<string> }>();
  constructor(private readonly kindOf: (e: ForensicEvent) => string) {}
  add(e: ForensicEvent, cells: readonly Cell[]): void {
    for (const { period, host } of cells) {
      const seen = this.periods.get(period) ?? { hosts: new Set<string>(), kinds: new Set<string>() };
      seen.hosts.add(host);
      seen.kinds.add(this.kindOf(e));
      this.periods.set(period, seen);
    }
  }
  hasPeriod(period: number): boolean {
    return this.periods.has(period);
  }
  hasHost(period: number, host: string): boolean {
    return !!this.periods.get(period)?.hosts.has(host);
  }
  hasKind(period: number, e: ForensicEvent): boolean {
    return !!this.periods.get(period)?.kinds.has(this.kindOf(e));
  }
}

interface Plan {
  cellsOf: (e: ForensicEvent) => Cell[];
  coverage: Coverage;
  /** Free rows per period, in rank order. */
  rowsIn: Map<number, ForensicEvent[]>;
}

function planAt(
  pool: readonly ForensicEvent[],
  held: readonly ForensicEvent[],
  spread: HourSpread,
  hours: number,
): Plan {
  const heldIds = new Set(held.map((e) => e.id));
  const cellsOf = cellReader([...held, ...pool], spread, hours);
  const coverage = new Coverage(spread.kindOf);
  for (const e of [...held, ...(spread.shown ?? [])]) coverage.add(e, cellsOf(e));
  const rowsIn = new Map<number, ForensicEvent[]>();
  for (const e of pool) {
    if (heldIds.has(e.id)) continue;
    for (const period of new Set(cellsOf(e).map((c) => c.period))) {
      const rows = rowsIn.get(period);
      if (rows) rows.push(e);
      else rowsIn.set(period, [e]);
    }
  }
  return { cellsOf, coverage, rowsIn };
}

/**
 * Up to `seats` rows of `ranked` (best first) for the hours that neither `held` nor `spread.shown`
 * shows; `hosts` false stops after one row per hour. Deterministic.
 */
export function spreadRows(
  ranked: readonly ForensicEvent[],
  held: readonly ForensicEvent[],
  seats: number,
  spread: HourSpread,
  hosts = true,
): ForensicEvent[] {
  const pool = ranked.filter((e) => spread.momentsOf(e).length > 0);
  if (seats <= 0 || !pool.length) return [];
  const missing = (p: Plan): number => [...p.rowsIn.keys()].filter((k) => !p.coverage.hasPeriod(k)).length;
  let plan = planAt(pool, held, spread, PERIOD_HOURS[0]);
  for (const hours of PERIOD_HOURS.slice(1)) {
    if (missing(plan) <= seats) break;
    plan = planAt(pool, held, spread, hours);
  }
  const { cellsOf, coverage, rowsIn } = plan;
  const periods = [...rowsIn.keys()].sort((a, b) => a - b);
  const picked: ForensicEvent[] = [];
  const take = (e: ForensicEvent): void => {
    picked.push(e);
    coverage.add(e, cellsOf(e));
  };
  for (const period of periods) {
    if (picked.length >= seats) return picked;
    if (!coverage.hasPeriod(period)) take((rowsIn.get(period) as ForensicEvent[])[0]);
  }
  // A row whose host is shown (every picked row's is) can never be the next one.
  const newHost = (period: number) => (e: ForensicEvent) =>
    cellsOf(e).some((c) => c.period === period && c.host !== "" && !coverage.hasHost(period, c.host));
  for (let open = hosts ? periods : []; open.length;) {
    const next: number[] = [];
    for (const period of open) {
      if (picked.length >= seats) return picked;
      const rows = (rowsIn.get(period) as ForensicEvent[]).filter(newHost(period));
      if (!rows.length) continue;
      rowsIn.set(period, rows); // hosts are only ever added, so a dropped row stays dropped
      take(rows.find((e) => !coverage.hasKind(period, e)) ?? rows[0]);
      next.push(period);
    }
    open = next;
  }
  return picked;
}
