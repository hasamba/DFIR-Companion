// Which tools of a merged row read the SAME log record as the row's own record id (#3203).
//
// A merged row unions `sources` from members joined by ANY correlation step, so it cannot say on its
// own which of its tools are two readings of one record (Hayabusa and Chainsaw over one Security.evtx)
// and which are independent observations (an EDR that saw the same process creation). Counting the
// first as two tools lifted single-source findings over their confidence cap. `recordReaders` keeps
// that lineage: the real sources that read the row's own `sourceRecordId`, on the same machine, at
// the record's own time.
//
// A member contributes only when it carries the primary's record id, sits on the same machine (the
// #3202 full-host rule) and was recorded inside the window of the primary's time (a reused record
// number after a log clear is another record, #3201). It contributes its own `recordReaders` when it
// has them; otherwise its real source only when it has exactly ONE (a raw import row). A legacy
// multi-source row with no lineage contributes nothing — its tools stay independent, as before.
//
// The lineage follows a LINEAGE ANCHOR, not always the primary (#3260). An EDR row of equal severity
// and higher trust wins primary over the merged Hayabusa+Chainsaw row, and keeps no record id (the
// record id follows the shown text). Its row must still say that Hayabusa and Chainsaw read ONE
// record, or the count goes back to three tools. So the lineage is taken from the member that carries
// a record, and the record it describes is kept beside it in `recordReadersRecordId` — never in
// `sourceRecordId`, which the record-identity step and the merge index read: claiming a borrowed id
// would let a later import correlate onto a record this row never came from.

import { createHash } from "node:crypto";
import type { ForensicEvent } from "./stateTypes.js";
import { sameMachine, shortHost } from "./correlateHost.js";
import { realSources } from "./correlateRecordClusters.js";

/** The record a row's lineage describes: the borrowed one when set (#3260), else its own record id. */
export function lineageRecordId(e: ForensicEvent): string | undefined {
  return e.recordReadersRecordId ?? e.sourceRecordId;
}

/** The record readers one row stands for: its lineage, or its single raw source; [] when unknown. */
export function ownReaders(e: ForensicEvent): string[] {
  if (e.recordReaders?.length) return e.recordReaders;
  const real = realSources([e]);
  return real.length === 1 ? real : [];
}

/**
 * The member whose record the merged row's lineage describes (#3260): the primary when it carries a
 * record; else the record-bearing member that stands for the most readers (first in member order on
 * a tie); else the primary.
 */
export function lineageAnchor(primary: ForensicEvent, events: readonly ForensicEvent[]): ForensicEvent {
  if (lineageRecordId(primary)) return primary;
  let best: ForensicEvent | undefined;
  for (const m of events) {
    if (!lineageRecordId(m)) continue;
    if (!best || ownReaders(m).length > ownReaders(best).length) best = m;
  }
  return best ?? primary;
}

/** The members that read the anchor's record: same lineage id, same machine, inside the window. */
function recordMembers(
  anchor: ForensicEvent,
  events: readonly ForensicEvent[],
  windowMs: number,
): ForensicEvent[] {
  const id = lineageRecordId(anchor);
  if (!id) return [];
  const t0 = Date.parse(anchor.timestamp);
  return events.filter((m) => {
    if (m === anchor) return true;
    if (lineageRecordId(m) !== id || !sameMachine(anchor.asset, m.asset)) return false;
    const t = Date.parse(m.timestamp);
    return !Number.isNaN(t0) && !Number.isNaN(t) && Math.abs(t - t0) <= windowMs;
  });
}

/** The merged row's `recordReaders`, or undefined when the anchor names no record or no reader is known. */
export function recordReadersOf(
  anchor: ForensicEvent,
  events: readonly ForensicEvent[],
  windowMs: number,
): string[] | undefined {
  const readers = new Set(recordMembers(anchor, events, windowMs).flatMap(ownReaders));
  return readers.size ? [...readers].sort() : undefined;
}

// A re-import of a reading the merged row folded in but does not show (#3261). Step 0 keys a row on
// its time + cleaned text, and only the primary's text survives a merge; step 0b refuses a parser the
// row already carries (that is how two Sigma rules on one record stay two rows). So the exact key of
// each hidden reading is remembered, hashed, and step 0 matches a re-imported row against it.

/** The short hash of a row's exact key (`time cleanedText`), as recordReadingKeys stores it. */
export function readingKeyHash(exactKey: string): string {
  return createHash("sha256").update(exactKey).digest("hex").slice(0, 16);
}

/**
 * The merged row's `recordReadingKeys`: the hashed exact key of every record-reading member other
 * than the primary, plus the keys those members (and the primary) already carried; the primary's own
 * key is dropped. Sorted; undefined when empty. `exactKeyOf` is correlate.ts's `time cleanedText`.
 */
export function recordReadingKeysOf(
  anchor: ForensicEvent,
  primary: ForensicEvent,
  events: readonly ForensicEvent[],
  windowMs: number,
  exactKeyOf: (e: ForensicEvent) => string,
): string[] | undefined {
  const keys = new Set(primary.recordReadingKeys ?? []);
  for (const m of recordMembers(anchor, events, windowMs)) {
    for (const k of m.recordReadingKeys ?? []) keys.add(k);
    if (m !== primary) keys.add(readingKeyHash(exactKeyOf(m)));
  }
  keys.delete(readingKeyHash(exactKeyOf(primary)));
  return keys.size ? [...keys].sort() : undefined;
}

/** The lineage fields a merged row carries (#3203, #3260, #3261); each omitted when empty. */
export function mergedLineage(
  primary: ForensicEvent,
  events: readonly ForensicEvent[],
  windowMs: number,
  exactKeyOf: (e: ForensicEvent) => string,
): Pick<ForensicEvent, "recordReaders" | "recordReadersRecordId" | "recordReadingKeys"> {
  const anchor = lineageAnchor(primary, events);
  const recordReaders = recordReadersOf(anchor, events, windowMs);
  const lineageId = recordReaders ? lineageRecordId(anchor) : undefined;
  const recordReadingKeys = recordReadingKeysOf(anchor, primary, events, windowMs, exactKeyOf);
  return {
    ...(recordReaders ? { recordReaders } : {}),
    // Never `sourceRecordId`: that follows the shown text, and correlation reads it (#3260).
    ...(lineageId && lineageId !== primary.sourceRecordId ? { recordReadersRecordId: lineageId } : {}),
    ...(recordReadingKeys ? { recordReadingKeys } : {}),
  };
}

/**
 * Step 0 for a reading a merged row folded in but does not show (#3261): its exact key no longer
 * matches the row's text, so the row keeps a hash of it. Free when no row carries one; otherwise each
 * row's own key is hashed once. Same short host, then split by full host (#3202).
 */
export function unionHiddenReadings(
  evs: readonly ForensicEvent[],
  exactKeyOf: (e: ForensicEvent) => string,
  split: (idxs: readonly number[]) => number[][],
  union: (a: number, b: number) => boolean,
): void {
  const buckets = new Map<string, number[]>();
  evs.forEach((e, i) => {
    for (const h of e.recordReadingKeys ?? []) {
      const k = `${h} ${shortHost(e.asset)}`;
      (buckets.get(k) ?? buckets.set(k, []).get(k)!).push(i);
    }
  });
  if (!buckets.size) return;
  evs.forEach((e, i) => buckets.get(`${readingKeyHash(exactKeyOf(e))} ${shortHost(e.asset)}`)?.push(i));
  for (const idxs of buckets.values()) {
    if (idxs.length < 2) continue;
    for (const [first, ...rest] of split(idxs)) for (const i of rest) union(first, i);
  }
}
