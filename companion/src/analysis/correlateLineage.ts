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

import type { ForensicEvent } from "./stateTypes.js";
import { sameMachine } from "./correlateHost.js";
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

/** The merged row's `recordReaders`, or undefined when the anchor names no record or no reader is known. */
export function recordReadersOf(
  anchor: ForensicEvent,
  events: readonly ForensicEvent[],
  windowMs: number,
): string[] | undefined {
  const id = lineageRecordId(anchor);
  if (!id) return undefined;
  const t0 = Date.parse(anchor.timestamp);
  const readers = new Set<string>();
  for (const m of events) {
    if (m !== anchor) {
      if (lineageRecordId(m) !== id || !sameMachine(anchor.asset, m.asset)) continue;
      const t = Date.parse(m.timestamp);
      if (Number.isNaN(t0) || Number.isNaN(t) || Math.abs(t - t0) > windowMs) continue;
    }
    for (const r of ownReaders(m)) readers.add(r);
  }
  return readers.size ? [...readers].sort() : undefined;
}
