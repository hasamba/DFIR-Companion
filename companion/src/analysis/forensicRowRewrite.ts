import { onOwnGrade } from "./attackerAddressRaise.js";
import type { ForensicEvent } from "./stateTypes.js";
import type { ForensicRow, ForensicRowStore } from "./forensicRows.js";

// A version conflict means a writer outside the state lock changed the row between read and write.
// The row is read again and the change re-applied; after this many rounds it is left as it is —
// only a writer bypassing the lock can cause that, and the row then keeps that writer's content.
const REWRITE_ROUNDS = 3;

/**
 * rewriteStoredRows for every writer but the attacker-address sync: `transform` gets the row with its OWN
 * grade and text, and the raise the stored row carried is laid back on the result (#4029). A pass that
 * grades, caps or compares a row therefore never sees the raise, and never writes it into the row.
 */
export function rewriteRows(
  store: ForensicRowStore,
  caseId: string,
  rows: readonly ForensicRow[],
  transform: (e: ForensicEvent) => ForensicEvent,
): Promise<ForensicRow[]> {
  return rewriteStoredRows(store, caseId, rows, (e) => onOwnGrade(e, transform));
}

/**
 * Apply `transform` to `rows` and write back only the rows it changed, by row id and version. A row
 * another writer changed in between is re-read and transformed again; a row deleted in between is
 * never re-inserted. Returns the rows as written. `transform` must be idempotent: a re-read row may
 * already carry part of the change.
 */
export async function rewriteStoredRows(
  store: ForensicRowStore,
  caseId: string,
  rows: readonly ForensicRow[],
  transform: (e: ForensicEvent) => ForensicEvent,
): Promise<ForensicRow[]> {
  const written: ForensicRow[] = [];
  let pending = rows;
  for (let round = 0; round < REWRITE_ROUNDS && pending.length; round++) {
    const changes = pending.flatMap((r) => {
      const next = transform(r.event);
      return next === r.event ? [] : [{ ...r, event: next }];
    });
    if (!changes.length) break;
    const result = await store.updateForensicRows(caseId, changes);
    const conflicted = new Set(result.conflicts);
    const missing = new Set(result.missing);
    written.push(...changes.filter((c) => !conflicted.has(c.rowId) && !missing.has(c.rowId)));
    if (!conflicted.size) break;
    pending = await store.forensicRowsByRowId(caseId, [...conflicted]);
  }
  return written;
}
