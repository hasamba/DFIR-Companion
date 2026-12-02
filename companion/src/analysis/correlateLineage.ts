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

import type { ForensicEvent } from "./stateTypes.js";
import { fqdnOf, shortHost } from "./correlateHost.js";
import { realSources } from "./correlateRecordClusters.js";

/** Two asset spellings that may name one machine: same short host, and no two different FQDNs. */
export function sameMachine(a: string | undefined, b: string | undefined): boolean {
  if (shortHost(a) !== shortHost(b)) return false;
  const fa = fqdnOf(a),
    fb = fqdnOf(b);
  return !fa || !fb || fa === fb;
}

/** The record readers one row stands for: its lineage, or its single raw source; [] when unknown. */
export function ownReaders(e: ForensicEvent): string[] {
  if (e.recordReaders?.length) return e.recordReaders;
  const real = realSources([e]);
  return real.length === 1 ? real : [];
}

/** The merged row's `recordReaders`, or undefined when it keeps no record id or no reader is known. */
export function recordReadersOf(
  primary: ForensicEvent,
  events: readonly ForensicEvent[],
  windowMs: number,
): string[] | undefined {
  const id = primary.sourceRecordId;
  if (!id) return undefined;
  const t0 = Date.parse(primary.timestamp);
  const readers = new Set<string>();
  for (const m of events) {
    if (m !== primary) {
      if (m.sourceRecordId !== id || !sameMachine(primary.asset, m.asset)) continue;
      const t = Date.parse(m.timestamp);
      if (Number.isNaN(t0) || Number.isNaN(t) || Math.abs(t - t0) > windowMs) continue;
    }
    for (const r of ownReaders(m)) readers.add(r);
  }
  return readers.size ? [...readers].sort() : undefined;
}
