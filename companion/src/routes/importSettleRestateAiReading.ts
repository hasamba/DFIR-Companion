// Writes the super-timeline half of the AI reading note (analysis/aiPartnerRestate.ts, #4077) after an
// import or a recovery.

import { hasAiReading, restateAiReadingRows } from "../analysis/aiPartnerRestate.js";
import { SCAN_PAGE_ROWS, type ForensicRowStore } from "../analysis/forensicRows.js";
import type { PatternCopyStore } from "../analysis/patternRowRestate.js";
import type { ForensicEvent } from "../analysis/stateTypes.js";
import type { SettleScope } from "./importSettleRows.js";

async function scanned(store: ForensicRowStore, caseId: string): Promise<ForensicEvent[]> {
  const out: ForensicEvent[] = [];
  for await (const batch of store.forensicTimelineBatches(caseId, { limit: SCAN_PAGE_ROWS }))
    out.push(...batch.filter(hasAiReading));
  return out;
}

async function written(
  store: ForensicRowStore,
  caseId: string,
  scope: SettleScope,
): Promise<ForensicEvent[]> {
  if (!scope.touchedKnown) return scanned(store, caseId);
  const out: ForensicEvent[] = [];
  for (let i = 0; i < scope.addedIds.length; i += SCAN_PAGE_ROWS) {
    const rows = await store.forensicRowsById(caseId, scope.addedIds.slice(i, i + SCAN_PAGE_ROWS));
    out.push(...rows.map((r) => r.event).filter(hasAiReading));
  }
  for (let i = 0; i < scope.touchedRowIds.length; i += SCAN_PAGE_ROWS) {
    const rows = await store.forensicRowsByRowId(caseId, scope.touchedRowIds.slice(i, i + SCAN_PAGE_ROWS));
    out.push(...rows.map((r) => r.event).filter(hasAiReading));
  }
  return out;
}

/** The normal settle: the rows it added or touched. */
export async function restateAiReadingCopies(
  store: ForensicRowStore,
  superStore: Partial<PatternCopyStore> | undefined,
  caseId: string,
  scope: SettleScope,
): Promise<number> {
  if (!superStore?.get) return 0;
  return restateAiReadingRows(superStore, caseId, await written(store, caseId, scope));
}

/** A recovered or resumed import: the row it raised may come from any earlier source, so all are read. */
export async function restateAllAiReadingCopies(
  store: ForensicRowStore,
  superStore: Partial<PatternCopyStore> | undefined,
  caseId: string,
): Promise<number> {
  if (!superStore?.get) return 0;
  return restateAiReadingRows(superStore, caseId, await scanned(store, caseId));
}
