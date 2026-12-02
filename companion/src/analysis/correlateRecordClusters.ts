// The record-identity step of correlate.ts (step 0b, #688), split into time clusters (#3201).
//
// EventRecordID restarts when a log is cleared, so one bucket (same record id, same host) can hold
// two physical records years apart — and each may have been read by two parsers. Comparing every
// member only with the bucket's first member left the second record's two readings as two rows.
// The bucket is cut into clusters first: sorted by time, a new cluster starts when a member falls
// more than the window after the cluster's FIRST member (anchored, so a chain of rows just inside
// the window cannot grow without bound). Inside a cluster the input order is restored and the
// anchor rule runs unchanged.

import type { ForensicEvent } from "./stateTypes.js";

/** Real source names only — blanks and the legacy "unknown source" placeholder are dropped. */
export function realSources(events: readonly ForensicEvent[]): string[] {
  return [...new Set(events.flatMap((e) => e.sources ?? []).filter((s) => s && s !== "unknown source"))];
}

/** Cut dated indices into clusters anchored on their first member's time; input order inside each. */
export function timeClusters(
  indices: readonly number[],
  timeOf: (i: number) => number,
  windowMs: number,
): number[][] {
  const sorted = [...indices].sort((a, b) => timeOf(a) - timeOf(b) || a - b);
  const clusters: number[][] = [];
  let start = Number.NEGATIVE_INFINITY;
  for (const i of sorted) {
    const t = timeOf(i);
    if (!clusters.length || t - start > windowMs) {
      clusters.push([]);
      start = t;
    }
    clusters[clusters.length - 1].push(i);
  }
  return clusters.map((c) => c.sort((a, b) => a - b));
}

/**
 * The anchor rule inside one cluster: a row joins the anchor only when it adds a parser the
 * gathered sources do not already carry (overlap, so a second pass stays a no-op), and only while
 * its time is inside the window of the anchor's.
 */
export function unionRecordCluster(
  idxs: readonly number[],
  evs: readonly ForensicEvent[],
  timeOf: (i: number) => number,
  windowMs: number,
  union: (a: number, b: number) => boolean,
): void {
  if (idxs.length < 2) return;
  const anchor = idxs[0];
  const anchorTime = timeOf(anchor);
  const claimed = new Set(realSources([evs[anchor]]));
  for (const i of idxs.slice(1)) {
    const mine = realSources([evs[i]]);
    if (mine.some((src) => claimed.has(src))) continue; // same parser → a second finding, not a duplicate
    if (Math.abs(timeOf(i) - anchorTime) > windowMs) continue;
    if (!union(anchor, i)) continue; // refused by the guard → this parser is still unclaimed
    for (const src of mine) claimed.add(src);
  }
}
