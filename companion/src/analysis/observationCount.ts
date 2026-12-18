// How many INDEPENDENT tools observed something, across a set of timeline rows (#3203, #3244).
//
// Two parsers reading one log record are one observation, not two-tool corroboration: the project
// already says so for IOCs ("two importers that parsed the same script are not two observations",
// #1474). The count is a union-find over tool NAMES: two tools are joined whenever they read the same
// record — they share one row's `recordReaders` (correlateLineage.ts), or they are separate unmerged
// rows with the same record id, the same machine (#3202) and times inside one cluster (#3201). The
// independent count is the number of components. It errs toward under-claiming when the same two
// parsers also read different records, which is the project's stated preference: over-claiming that
// two tools agree is worse than missing a match.
//
// A legacy merged row with no `recordReaders` cannot say which of its tools read one record, so its
// tools stay independent — today's count, not corrected.

import type { ForensicEvent } from "./stateTypes.js";
import { shortHost, splitByFullHost } from "./correlateHost.js";
import { realSources, recordKey, timeClusters } from "./correlateRecordClusters.js";
import { ownReaders } from "./correlateLineage.js";

/** The correlate window two readings of one record are stamped inside (correlate.ts default). */
export const RECORD_WINDOW_MS = 2000;

export interface ToolCount {
  /** Tools that observed it independently — the number the 2+ corroboration rules read. */
  independent: number;
  /** Distinct real tool names — the honest list a label shows. */
  readings: number;
}

class NameUnion {
  private parent = new Map<string, string>();
  has(x: string): boolean {
    return this.parent.has(x);
  }
  add(x: string): void {
    if (!this.parent.has(x)) this.parent.set(x, x);
  }
  find(x: string): string {
    let r = x;
    while (this.parent.get(r) !== r) r = this.parent.get(r)!;
    return r;
  }
  join(names: readonly string[]): void {
    for (const n of names) this.add(n);
    for (const n of names.slice(1)) this.parent.set(this.find(n), this.find(names[0]));
  }
  components(): number {
    return [...this.parent.keys()].filter((k) => this.find(k) === k).length;
  }
}

/** Separate rows that are readings of one physical record: same id, same machine, one time cluster. */
function sameRecordClusters(events: readonly ForensicEvent[], windowMs: number): number[][] {
  const byRecord = new Map<string, number[]>();
  events.forEach((e, i) => {
    if (!e.sourceRecordId || Number.isNaN(Date.parse(e.timestamp))) return;
    const k = `${recordKey(e)} ${shortHost(e.asset)}`;
    (byRecord.get(k) ?? byRecord.set(k, []).get(k)!).push(i);
  });
  const at = (i: number): number => Date.parse(events[i].timestamp);
  return [...byRecord.values()]
    .filter((b) => b.length > 1)
    .flatMap((b) => splitByFullHost(b, events))
    .flatMap((g) => timeClusters(g, at, windowMs))
    .filter((c) => c.length > 1);
}

/** Independent and total tool counts over `events` (see the header for the rule). */
export function independentToolCount(
  events: readonly ForensicEvent[],
  windowMs: number = RECORD_WINDOW_MS,
): ToolCount {
  const u = new NameUnion();
  for (const e of events) {
    const real = realSources([e]);
    for (const s of real) u.add(s);
    // A reader the row no longer names as a source is ignored, never counted as a tool of its own.
    if (e.recordReaders?.length) u.join(e.recordReaders.filter((r) => real.includes(r)));
  }
  const readings = new Set(realSources(events)).size;
  for (const cluster of sameRecordClusters(events, windowMs)) {
    u.join([...new Set(cluster.flatMap((i) => ownReaders(events[i]).filter((r) => u.has(r))))]);
  }
  return { independent: u.components(), readings };
}
