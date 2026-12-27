import type { ForensicEvent } from "./stateTypes.js";
import { byEventTime } from "./forensicSort.js";
import { resolveHost, type HostAliasIndex } from "./hostAlias.js";
import type { SelectionClass } from "./ai/synthSelectClass.js";
import type { CommandSeat } from "./ai/synthCommandSeats.js";
import { busyMediumRows, inBusyPeriod, type BusyPeriod } from "./synthBusyPeriod.js";
import { operationKeys, operationOutcomeKeys, operationShare } from "./synthSelectOperation.js";
import { signInPairKeys } from "./synthSignInSeats.js";
import { periodMediumLeftOut, type PeriodMediumCut } from "./synthCoverageText.js";

/**
 * Medium rows of the busiest period outrank Low rows from outside it (#4041).
 *
 * The behavioral fills (context around anchors, corroborated, technique, rare, spread) and the
 * earliest rows do not look at severity or time, so build-day Low rows took seats while Medium alerts
 * from the attack were cut. This pass runs after them and swaps one for one. Seats held for one thing
 * each (command, account, session, cloud operation, sign-in) are not touched, nor is a row that is the
 * only seated evidence of a cloud operation or sign-in pair (up to the operation share). With no
 * waiting Medium row nothing moves.
 *
 * The earliest rows above Info keep a few seats whatever waits (#4052): without them a busy period full
 * of Medium rows hides how the case began (the first odd logon, the first probe).
 */

/** Most prompt rows the earliest rows above Info keep; the selector's own "earliest" count (#4052). */
export const EARLIEST_PROTECTED_ROWS = 15;
/** And no more than this share of the filled budget, for a small (token-fitted) selection. */
export const EARLIEST_PROTECTED_SHARE = 0.05;

export interface PriorityWindow {
  window: BusyPeriod;
  /** Whether a row of the pool stands for something inside the window. Default: its own timestamp. */
  inWindow?: (e: ForensicEvent) => boolean;
  /** The row that takes this row's seat after selection (a completion folded onto its start). */
  seatedAs?: (id: string) => string | undefined;
}

// Generic classes, the first to give up a seat first.
const EVICTION_ORDER: readonly SelectionClass[] = [
  "spread",
  "technique",
  "rare",
  "corroborated",
  "anchor_context",
  "earliest",
];

/** The guarantees a row is evidence of: its cloud operation, outcome and sign-in pair. */
export function evidenceKeys(e: ForensicEvent): string[] {
  return [
    ...[...operationKeys([e])].map((k) => `op|${k}`),
    ...[...operationOutcomeKeys([e])].map((k) => `outcome|${k}`),
    ...[...signInPairKeys([e])].map((k) => `signin|${k}`),
  ];
}

/** What the caller's pinned rows already show, in the selector's option names. */
export interface PinnedEvidence {
  shownOperations?: ReadonlySet<string>;
  shownOutcomes?: ReadonlySet<string>;
  shownSignIns?: ReadonlySet<string>;
}

export function pinnedKeys(p: PinnedEvidence): Set<string> {
  return new Set([
    ...[...(p.shownOperations ?? [])].map((k) => `op|${k}`),
    ...[...(p.shownOutcomes ?? [])].map((k) => `outcome|${k}`),
    ...[...(p.shownSignIns ?? [])].map((k) => `signin|${k}`),
  ]);
}

/**
 * The allowance of the earliest rows above Info (#4052), counted in shown rows: `held` are the seats
 * that may not be given up (one per row), `unseated` the rows that have none yet.
 */
export function earliestAllowance(
  events: readonly ForensicEvent[],
  classOf: ReadonlyMap<string, SelectionClass>,
  shownAs: (e: ForensicEvent) => string,
): { held: Set<string>; unseated: ForensicEvent[] } {
  const size = Math.min(EARLIEST_PROTECTED_ROWS, Math.floor(classOf.size * EARLIEST_PROTECTED_SHARE));
  const early = new Map<string, ForensicEvent>();
  const dated = events.filter((e) => e.severity !== "Info" && !Number.isNaN(Date.parse(e.timestamp)));
  for (const e of dated.sort(byEventTime)) {
    if (early.size >= size) break;
    if (!early.has(shownAs(e))) early.set(shownAs(e), e);
  }
  const seat = new Map<string, string>();
  for (const e of events) {
    const row = shownAs(e);
    // The row's own seat before the seat of a completion folded onto it.
    if (classOf.has(e.id) && early.has(row) && (!seat.has(row) || e.id === row)) seat.set(row, e.id);
  }
  return {
    held: new Set(seat.values()),
    unseated: [...early].filter(([row]) => !seat.has(row)).map(([, e]) => e),
  };
}

/** Swaps waiting in-window Medium rows into generic out-of-window Low seats. Mutates `classOf`. */
export function seatPeriodMedium(
  events: readonly ForensicEvent[],
  classOf: Map<string, SelectionClass>,
  options: PinnedEvidence & { priorityWindow?: PriorityWindow | null },
  commandSeats: readonly CommandSeat[],
  rarityOf?: (e: ForensicEvent) => number,
): void {
  const priority = options.priorityWindow;
  if (!priority) return;
  const { window, seatedAs } = priority;
  const inWindow = priority.inWindow ?? ((e: ForensicEvent) => inBusyPeriod(e, window));
  // One seat per row the prompt shows: a completion and its start are one row.
  const shownAs = (e: ForensicEvent): string => seatedAs?.(e.id) ?? e.id;
  const covered = new Set(events.filter((e) => classOf.has(e.id)).map(shownAs));
  const waiting = busyMediumRows(events, window, classOf, rarityOf, inWindow).filter((e) => {
    const row = shownAs(e);
    if (covered.has(row)) return false;
    covered.add(row);
    return true;
  });
  if (!waiting.length) return;

  const earliest = earliestAllowance(events, classOf, shownAs);
  const held = new Set([...commandSeats.map((s) => s.event.id), ...earliest.held]);
  // Earliest rows without a seat go first; each seat is offered to them, then to the Medium rows.
  const unseated = new Set(earliest.unseated.map(shownAs));
  const queues: { cls: SelectionClass; rows: ForensicEvent[] }[] = [
    { cls: "earliest", rows: [...earliest.unseated] },
    { cls: "burst", rows: waiting.filter((e) => !unseated.has(shownAs(e))) },
  ];
  const rank = (e: ForensicEvent): number => EVICTION_ORDER.indexOf(classOf.get(e.id) as SelectionClass);
  const evictable = events
    .filter(
      (e) =>
        (e.severity === "Low" || e.severity === "Info") &&
        rank(e) >= 0 &&
        !held.has(e.id) &&
        !Number.isNaN(Date.parse(e.timestamp)) &&
        !inWindow(e),
    )
    .sort((a, b) => rank(a) - rank(b) || byEventTime(b, a));
  const seated = new Map<string, number>();
  for (const e of events)
    if (classOf.has(e.id)) for (const k of evidenceKeys(e)) seated.set(k, (seated.get(k) ?? 0) + 1);

  const pinned = pinnedKeys(options);
  // Every build row can show its own operation, so what the guard keeps is held, with the operation
  // seats, to the operation share; past it the Medium row wins and the operation is disclosed as unsent.
  const operationSeats = [...classOf.values()].filter((c) => c === "operation").length;
  let guarded = operationShare(classOf.size, Number.MAX_SAFE_INTEGER) - operationSeats;

  for (const e of evictable) {
    const open = queues.filter((q) => q.rows.length);
    if (!open.length) break;
    const keys = evidenceKeys(e);
    // Kept only when the swap would lose evidence: no pin, other seat or the incoming row shows it.
    const loses = (added: readonly string[]): boolean =>
      keys.some((k) => seated.get(k) === 1 && !pinned.has(k) && !added.includes(k));
    const queue = open.find((q) => guarded <= 0 || !loses(evidenceKeys(q.rows[0])));
    if (!queue) {
      guarded--;
      continue;
    }
    const incoming = queue.rows.shift() as ForensicEvent;
    for (const k of keys) seated.set(k, (seated.get(k) ?? 1) - 1);
    for (const k of evidenceKeys(incoming)) seated.set(k, (seated.get(k) ?? 0) + 1);
    classOf.delete(e.id);
    classOf.set(incoming.id, queue.cls);
  }
}

const MAX_HOSTS_NAMED = 5;
const MAX_HOST_CHARS = 40;

// A host name is evidence text and this one is written into the prompt header, outside the fence, so
// only name characters pass: no spaces, brackets or line breaks.
function hostLabel(raw: string): string {
  return raw.replace(/[^\p{L}\p{N}._$-]+/gu, "_").slice(0, MAX_HOST_CHARS);
}

/** The in-window Medium rows of `scopedEvents` that `shownIds` does not hold, counted per host. */
export function periodMediumCut(
  scopedEvents: readonly ForensicEvent[],
  window: BusyPeriod | null,
  shownIds: ReadonlySet<string>,
  aliasIndex?: HostAliasIndex,
): PeriodMediumCut | null {
  if (!window) return null;
  const counts = new Map<string, number>();
  for (const e of scopedEvents) {
    if (e.severity !== "Medium" || shownIds.has(e.id) || !inBusyPeriod(e, window)) continue;
    const raw = e.asset?.trim() ?? "";
    const name = raw && aliasIndex ? resolveHost(aliasIndex, raw) : raw.toLowerCase();
    const host = name ? hostLabel(name) : "no-host";
    counts.set(host, (counts.get(host) ?? 0) + 1);
  }
  if (!counts.size) return null;
  const ranked = [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  return {
    total: ranked.reduce((n, [, c]) => n + c, 0),
    hosts: ranked.slice(0, MAX_HOSTS_NAMED).map(([host, count]) => ({ host, count })),
    otherHosts: Math.max(0, ranked.length - MAX_HOSTS_NAMED),
  };
}

/** The clause added to the prompt's omission note; "" when nothing was cut. */
export function periodMediumPromptNote(cut: PeriodMediumCut | null): string {
  if (!cut) return "";
  return `. ${periodMediumLeftOut(cut)}: a host named here may show attacker activity you were not given`;
}
