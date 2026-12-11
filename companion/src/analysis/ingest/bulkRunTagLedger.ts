import type { BulkRunHandle } from "./velociraptorBulk.js";

/**
 * The tags one batched run's tagger created (#3582), so its rollback removes exactly those. The
 * rows it deleted are not enough: the tagger tags a whole batch before a hunt artifact's row budget
 * cuts it, and the super cap can evict the run's own rows during the run — tags on events that were
 * never stored, or are no longer. Keying by those rows was also too wide: it removed a tagger tag an
 * earlier run had written on a row the failed run inserted again.
 *
 * Held beside the handle, not on it: the handle's shape is unchanged (the caller's commit-point
 * rollback still gets everything through `result.run`), and the ids go with the handle. Each commit
 * point forgets them, since a hunt collect keeps its runs' handles until its settle.
 */
const ledger = new WeakMap<BulkRunHandle, string[]>();

/** Add the ids of tags this run's tagger is about to write (#3582); an id never written matches no tag.
 * A loop, not a spread: a batch can hold 100k. */
export function noteRunTags(run: BulkRunHandle, tagIds: readonly string[] | undefined): void {
  if (!tagIds?.length) return;
  let ids = ledger.get(run);
  if (!ids) ledger.set(run, (ids = []));
  for (const id of tagIds) ids.push(id);
}

/** The ids of every tag this run's tagger created, in creation order; empty once forgotten. */
export function runTagIds(run: BulkRunHandle): readonly string[] {
  return ledger.get(run) ?? [];
}

/** The run committed: its tags are the case's now, and nothing will roll them back. */
export function forgetRunTags(run: BulkRunHandle): void {
  ledger.delete(run);
}
