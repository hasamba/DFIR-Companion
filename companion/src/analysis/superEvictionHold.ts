import { earliestTime, latestTime } from "./timeOrder.js";

// #3572: which case databases have a batched import open whose super-timeline evictions are held
// (#2816). While one is, the analyst-driven cap passes — an unstar, and the protection re-derive an
// unstar triggers — evict nothing; the import's commit cap pass carries out whatever they would have
// evicted, and a rollback finds every row the case held before the run.
//
// Process memory on purpose, like the run's fence: a crash cannot leave a hold behind. Keyed by the
// case database path, not by store instance — the runtime builds more than one SuperTimelineStore.
// A count, not a flag, so overlapping holds on one case stay held until the last one ends.
const holds = new Map<string, number>();

/** Open a hold on one case database. The returned release is idempotent. */
export function openSuperEvictionHold(dbPath: string): () => void {
  holds.set(dbPath, (holds.get(dbPath) ?? 0) + 1);
  let open = true;
  return () => {
    if (!open) return;
    open = false;
    const left = (holds.get(dbPath) ?? 1) - 1;
    if (left > 0) holds.set(dbPath, left);
    else holds.delete(dbPath);
  };
}

export function superEvictionsHeld(dbPath: string): boolean {
  return holds.has(dbPath);
}

/**
 * What one run of the cap dropped (#1535). `from`/`to` are the earliest and latest EVENT times
 * among the evicted rows and are "" when every one of them was undated — a span, not a window:
 * nothing says the cap took every row between them. Eviction age itself is insertion order, not
 * event time, so these two never describe which rows went, only what the analyst lost sight of.
 */
export interface SuperEviction {
  count: number;
  /** How many of them were rows a named rule had deliberately set aside. */
  setAside: number;
  from: string;
  to: string;
}

export const NO_EVICTION: SuperEviction = { count: 0, setAside: 0, from: "", to: "" };

/**
 * One import can append many times — a hunt writes one file per artifact. Its card must report the
 * whole collection, so the summaries add up: counts sum, and the span widens to cover both. An
 * absent span contributes nothing rather than an empty bound.
 */
export function mergeEvictions(a: SuperEviction | undefined, b: SuperEviction | undefined): SuperEviction {
  if (!a?.count) return b?.count ? { ...b } : { ...NO_EVICTION };
  if (!b?.count) return { ...a };
  const ends = [a.from, b.from, a.to, b.to];
  return {
    count: a.count + b.count,
    setAside: a.setAside + b.setAside,
    from: earliestTime(ends) ?? "",
    to: latestTime(ends) ?? "",
  };
}

/**
 * What one import's batched runs said the cap dropped (#2816), kept by the import itself — not by
 * the store or the case — until its record is written. A batched forensic run returns the case
 * state only, and its later settle cannot see rows the run's own cap passes already removed.
 */
export interface SuperEvictionTally {
  add(evicted: SuperEviction): void;
  /** The import's settle result with the runs' reports added; unchanged when no run reported. */
  plus(settled: SuperEviction | undefined): SuperEviction | undefined;
}

export function createSuperEvictionTally(): SuperEvictionTally {
  let total: SuperEviction | undefined;
  return {
    add: (evicted) => void (total = mergeEvictions(total, evicted)),
    plus: (settled) => (total?.count ? mergeEvictions(total, settled) : settled),
  };
}
