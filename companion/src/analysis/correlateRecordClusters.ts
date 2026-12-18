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
import { AGW_ACCESS_SOURCE, AGW_WAF_SOURCE } from "./appGatewaySources.js";

/** Real source names only — blanks and the legacy "unknown source" placeholder are dropped. */
export function realSources(events: readonly ForensicEvent[]): string[] {
  return [...new Set(events.flatMap((e) => e.sources ?? []).filter((s) => s && s !== "unknown source"))];
}

// The App Gateway importer numbers records per FILE (`record:<n>`, #3692), and its rows carry no
// asset, so an access row from one upload and a WAF row from another can share an id and a second
// while being two different records (#3774). Its category — access (request and connection rows)
// or WAF — is read from the row's sources, so rows stored before the fix are covered too. A row
// naming both is a legacy merged row; it keeps the bare id. Two files of ONE category still share
// ids, but step 0b only joins rows that add a parser, so those never merge here.
const AGW_PER_FILE_ID = /^record:\d+$/;

/** The record-identity part of a step 0b key: the record id, scoped by App Gateway category. */
export function recordKey(e: ForensicEvent): string {
  const id = e.sourceRecordId ?? "";
  if (!AGW_PER_FILE_ID.test(id)) return id;
  const waf = e.sources?.includes(AGW_WAF_SOURCE) ?? false;
  const access = e.sources?.includes(AGW_ACCESS_SOURCE) ?? false;
  if (waf === access) return id;
  return `${id} ${waf ? "agw-waf" : "agw-access"}`;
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
