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
