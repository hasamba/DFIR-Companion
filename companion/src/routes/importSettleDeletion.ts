import type { ForensicRowStore } from "../analysis/forensicRows.js";
import {
  deleteAccessOf,
  lifecycleOf,
  pairedHandleRows,
  raiseHandleRow,
  type HandleLifecycleRow,
} from "../analysis/deletionHandleGrade.js";
import { rewriteByIdInPages, rowPages, type RunExclusive } from "./importSettleRows.js";

/**
 * Handle context for a deletion (#3920, analysis/deletionHandleGrade.ts): the Info 4656 / 4660 rows
 * this import added that share a handle with a DELETE 4663 it added are raised to Low. It runs after
 * the tagger and before demote (merge-all → tagger → this → demote, CLAUDE.md §7), so the raised rows
 * stay in the forensic timeline and every other Info row still leaves.
 *
 * Two passes over the added rows, a page at a time, so a pair split across pages (or across the files
 * of one batch, which settle once) still joins: the first collects the DELETE accesses; the second only
 * the lifecycle rows on those handles. Most imports hold no DELETE access and stop after the first.
 */
export async function gradeDeletionHandles(
  store: ForensicRowStore,
  lock: RunExclusive,
  caseId: string,
  addedIds: readonly string[],
): Promise<number> {
  if (!addedIds.length) return 0;
  const accesses = new Map<string, number[]>();
  for await (const page of lockedPages(store, lock, caseId, addedIds)) {
    for (const { event } of page) {
      const hit = deleteAccessOf(event);
      if (hit) push(accesses, hit.key, hit.at);
    }
  }
  if (!accesses.size) return 0;
  const lifecycles = new Map<string, HandleLifecycleRow[]>();
  for await (const page of lockedPages(store, lock, caseId, addedIds)) {
    for (const { event } of page) {
      const hit = lifecycleOf(event);
      if (hit && accesses.has(hit.key)) push(lifecycles, hit.key, hit.row);
    }
  }
  const raise = pairedHandleRows(accesses, lifecycles);
  if (!raise.size) return 0;
  return lock(caseId, () => rewriteByIdInPages(store, caseId, [...raise], raiseHandleRow));
}

// Local accumulators only: appended in place so a handle with many rows stays linear.
function push<V>(m: Map<string, V[]>, k: string, v: V): void {
  const l = m.get(k);
  if (l) l.push(v);
  else m.set(k, [v]);
}

/** The added rows a page at a time, each page read under the state lock. */
async function* lockedPages(
  store: ForensicRowStore,
  lock: RunExclusive,
  caseId: string,
  ids: readonly string[],
) {
  const pages = rowPages(store, caseId, ids);
  for (;;) {
    const next = await lock(caseId, () => pages.next());
    if (next.done) return;
    yield next.value;
  }
}
