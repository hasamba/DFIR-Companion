import { isDeepStrictEqual } from "node:util";
import type { ForensicEvent } from "./stateTypes.js";
import type { MergeStoredRow } from "./caseSqliteWorkerMerge.js";
import { storedForm, type StateStore } from "./stateStore.js";
import { upgradeForensicEvent } from "./canonicalEvent.js";
import { liftRaises, withoutAttackerRaise, type RaiseMarks } from "./attackerAddressRaise.js";
import { correlateEventsTracked } from "./correlate.js";
import { runTimelineChain } from "./stateMerge.js";
import { correlationKeys } from "./mergeIndex.js";
import { groupBulkReadsWithDropped } from "./cloudBulkRead.js";
import { storageKeyJoinsForm } from "./azureStorageKeyToRead.js";
import { windowNoteContradicted } from "./objectLoggingWindow.js";
import { SLICE_BUDGET_MS, mapYielding, yieldToEventLoop } from "./yieldToEventLoop.js";

/**
 * The row-level helpers of the incremental importer merge (#1874): reading stored rows, the
 * correlation closure, the fixed-point test and the stability test. incrementalMerge.ts drives them.
 */

/** A forensic row the merge holds: the stored row (absent for a new event) and its event. */
export interface HeldRow {
  stored?: MergeStoredRow;
  event: ForensicEvent;
  /** First appearance in the pre-sort timeline: the stored ordinal, or past every ordinal. */
  pre: number;
}

/**
 * Why a cloud pass over LOAD rows could act on these rows in a way the incremental merge does not
 * carry, or null.
 *
 * The bulk-read pass needs no gate here since #2544 for its group summaries and the object-logging
 * coverage row: the merge holds every row it reads or replaces (reads, role assumptions, object
 * records, its own rows, and the earliest AWS row when a selector change is held), and
 * incrementalMergeBulkTail.ts places what it re-emits as the full merge does. A truncation (more
 * reads by one principal than the pass measures) still falls back: it is untested at that scale here,
 * and a case holding 20,000 read rows is at the read limit anyway.
 *
 * The storage key → read join (#2539). Listings and account-key object ops are LOAD rows, so the
 * held rows decide whether a join forms exactly as the full merge's pass does; with none,
 * correlateStorageKeyToRead returns its input untouched. A join adds and replaces rows out of place,
 * which the incremental merge does not carry, so it falls back.
 *
 * The dated object-logging note (#2564). It and its selector change are LOAD rows, as are object
 * reads, so the held rows show when an earlier object record contradicts a stored note; the full
 * merge withdraws it, a removal the incremental merge does not carry, so it falls back.
 */
export function cloudPassWork(events: readonly ForensicEvent[]): string | null {
  if (groupBulkReadsWithDropped(events).dropped > 0)
    return "a correlation pass has work: cloud bulk read truncated";
  if (windowNoteContradicted(events)) return "a correlation pass has work: object-logging note withdrawn";
  if (storageKeyJoinsForm(events)) return "a correlation pass has work: storage key join";
  return null;
}

/** Past every stored ordinal: where the full merge appends a new event before sorting. */
export const NEW_ROW_BASE = 2 ** 50;

/** A stored forensic row as the merge works on it: with its own grade, any label raise off (#4029). */
export function eventOf(row: MergeStoredRow): ForensicEvent {
  return readBackPayload(row.payload);
}

/** The label raises of these stored rows, to lay back on what the merge makes of them (#4029). */
export function raiseMarksOf(rows: Iterable<MergeStoredRow>): RaiseMarks {
  const raised = [...rows].filter((r) => r.payload.includes('"attackerRaise":'));
  return liftRaises(raised.map((r) => JSON.parse(r.payload) as ForensicEvent)).marks;
}

/** The event as the NEXT merge will read it back: its stored form, parsed and upgraded. */
export function readBack(e: ForensicEvent): ForensicEvent {
  return readBackPayload(JSON.stringify(storedForm(e)));
}

/** readBack from the payload text a full save already made of the row (#3676: StateStore.saveFullForMerge). */
export function readBackPayload(payload: string): ForensicEvent {
  return withoutAttackerRaise(upgradeForensicEvent(JSON.parse(payload) as ForensicEvent));
}

/** byEventTime's key: the parsed time, or null (sorts last). */
export function timeKey(e: ForensicEvent): number | null {
  const t = Date.parse(e.timestamp);
  return Number.isNaN(t) ? null : t;
}

/** byEventTime, then first appearance — the order a stable sort of the pre-sort timeline produces. */
export function compareFinal(
  a: { t: number | null; pre: number },
  b: { t: number | null; pre: number },
): number {
  if (a.t !== b.t) {
    if (a.t === null) return 1;
    if (b.t === null) return -1;
    return a.t - b.t;
  }
  return a.pre - b.pre;
}

/**
 * Every clean stored row that shares a correlation bucket with `seedKeys`, and every row sharing a
 * bucket with those, to a fixed point, never the rows in `held`. The set returned plus `held` holds
 * every bucket that touches it whole. Returns null when a fetched row is not clean (a write landed
 * outside the merge; the caller takes the full path) or when the closure passes `limit` rows.
 */
export async function correlationClosure(
  store: StateStore,
  caseId: string,
  seedKeys: Iterable<string>,
  held: ReadonlySet<number>,
  limit: number,
): Promise<MergeStoredRow[] | null> {
  const seen = new Set<string>(seedKeys);
  let pending = [...seen];
  const exclude = new Set(held);
  const out: MergeStoredRow[] = [];
  while (pending.length) {
    const rows = await store.mergeRows(caseId, { keys: pending, excludeRowIds: [...exclude] });
    pending = [];
    for (const row of rows) {
      if (!row.index || row.index.version !== row.version) return null;
      exclude.add(row.rowId);
      out.push(row);
      for (const key of row.index.keys) {
        if (seen.has(key)) continue;
        seen.add(key);
        pending.push(key);
      }
    }
    if (out.length > limit) return null;
  }
  return out;
}

/**
 * Which of `values` the next merge's chain and per-row correlation steps would leave exactly as they
 * are — the rows it may skip. Only meaningful when no row of the case has a trigger (mergeIndex.ts):
 * then every pass is per-row, so one chain run over the batch answers for each row. The year clamp is
 * left out: the merge reads every row it would move.
 */
export function fixedPoints(
  values: readonly ForensicEvent[],
  at: string,
  distinctBareHosts?: ReadonlySet<string>, // the merge's dismissed bare names (#3250)
): boolean[] {
  const chain = runTimelineChain(values, [], at, FIXED_POINT_CLAMP, false, distinctBareHosts);
  const chained = byIdLastWins(chain);
  return values.map((v) => isFixedPoint(chained, v));
}

/** fixedPoints' chain runs with no year clamp (the row is copied as is) and no coverage row. */
export const FIXED_POINT_CLAMP = (events: readonly ForensicEvent[]): ForensicEvent[] => [...events];

/** The chained rows by id; a later row with the same id wins, as a Map built from the array does. */
export function byIdLastWins(events: readonly ForensicEvent[]): Map<string, ForensicEvent> {
  return new Map(events.map((e) => [e.id, e]));
}

/** Whether `v` comes out of the chain (`chained`) and a lone correlation exactly as it went in. */
export function isFixedPoint(chained: ReadonlyMap<string, ForensicEvent>, v: ForensicEvent): boolean {
  const after = chained.get(v.id);
  if (!after) return false;
  const [again] = correlateEventsTracked([after]).events;
  return isDeepStrictEqual(again, v);
}

/**
 * Whether the rows around a merge's output would fold on the NEXT merge: the output rows as they read
 * back, with every stored row sharing a bucket with them (or with a row this merge removed or rewrote)
 * — any group of two or more means today's merge would fold stored rows next time, so the next merge
 * must take the full path. Null when the closure could not be read.
 */
export async function foldsNextTime(
  store: StateStore,
  caseId: string,
  outputs: readonly ForensicEvent[],
  extraKeys: Iterable<string>,
  heldRowIds: ReadonlySet<number>,
  limit: number,
  distinctBareHosts?: ReadonlySet<string>,
  budgetMs = SLICE_BUDGET_MS, // #3964: the per-row steps run in slices
): Promise<boolean | null> {
  const keys = new Set<string>(extraKeys);
  const keysOf = await mapYielding(outputs, (e) => correlationKeys(e), budgetMs);
  for (const ks of keysOf) for (const k of ks) keys.add(k);
  const around = await correlationClosure(store, caseId, keys, heldRowIds, limit);
  if (!around) return null;
  const aroundEvents = await mapYielding(around, (r) => eventOf(r), budgetMs);
  await yieldToEventLoop();
  // A fold, not a raw group: a collector split (#3764) leaves a correlated pair as two rows for good.
  const next = correlateEventsTracked([...aroundEvents, ...outputs], { distinctBareHosts }); // #3248
  return next.absorbedInto.size > 0;
}
