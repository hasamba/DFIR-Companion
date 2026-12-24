// Writes the super-timeline half of the derived notes (analysis/aiPartnerRestate.ts, #4077, #4086)
// after an import or a recovery.

import { hasRestatedNote, restateAiReadingRows } from "../analysis/aiPartnerRestate.js";
import { SCAN_PAGE_ROWS, type ForensicRowStore } from "../analysis/forensicRows.js";
import type { ImportBaseline } from "../analysis/importBaseline.js";
import type { PatternCopyStore } from "../analysis/patternRowRestate.js";
import type { ForensicEvent } from "../analysis/stateTypes.js";
import { getServerLogger } from "../logging/serverLogger.js";
import { settleScope } from "./importSettleRows.js";

async function scanned(store: ForensicRowStore, caseId: string): Promise<ForensicEvent[]> {
  const out: ForensicEvent[] = [];
  for await (const batch of store.forensicTimelineBatches(caseId, { limit: SCAN_PAGE_ROWS }))
    out.push(...batch.filter(hasRestatedNote));
  return out;
}

// The scope is read when this runs, not at the start of the settle: a settle step may have rewritten
// an older row since. A touched row is checked with no note too, so a withdrawn note leaves its copy.
async function written(
  store: ForensicRowStore,
  caseId: string,
  baseline: ImportBaseline,
): Promise<ForensicEvent[]> {
  const scope = await settleScope(store, caseId, baseline);
  if (!scope.touchedKnown) return scanned(store, caseId);
  const out: ForensicEvent[] = [];
  for (let i = 0; i < scope.addedIds.length; i += SCAN_PAGE_ROWS) {
    const rows = await store.forensicRowsById(caseId, scope.addedIds.slice(i, i + SCAN_PAGE_ROWS));
    out.push(...rows.map((r) => r.event).filter(hasRestatedNote));
  }
  for (let i = 0; i < scope.touchedRowIds.length; i += SCAN_PAGE_ROWS) {
    const rows = await store.forensicRowsByRowId(caseId, scope.touchedRowIds.slice(i, i + SCAN_PAGE_ROWS));
    out.push(...rows.map((r) => r.event));
  }
  return out;
}

/** The normal settle: the rows the import added or touched. Non-fatal: it runs before demote too. */
export async function restateAiReadingCopies(
  store: ForensicRowStore,
  superStore: Partial<PatternCopyStore> | undefined,
  caseId: string,
  baseline: ImportBaseline,
): Promise<number> {
  if (!superStore?.get) return 0;
  try {
    return await restateAiReadingRows(superStore, caseId, await written(store, caseId, baseline));
  } catch (error) {
    getServerLogger().warn(
      `[import] ${caseId}: super-timeline copies of noted rows not updated — ${error instanceof Error ? error.message : String(error)}`,
      { caseId },
    );
    return 0;
  }
}

/** A re-grade's own rows (routes/importRegrade.ts), before its demote. Non-fatal. */
export async function restateRowsAiReadingCopies(
  store: ForensicRowStore,
  superStore: Partial<PatternCopyStore> | undefined,
  caseId: string,
  ids: readonly string[],
): Promise<number> {
  if (!superStore?.get || !ids.length) return 0;
  try {
    const noted: ForensicEvent[] = [];
    for (let i = 0; i < ids.length; i += SCAN_PAGE_ROWS) {
      const rows = await store.forensicRowsById(caseId, ids.slice(i, i + SCAN_PAGE_ROWS));
      noted.push(...rows.map((r) => r.event).filter(hasRestatedNote));
    }
    return await restateAiReadingRows(superStore, caseId, noted);
  } catch (error) {
    getServerLogger().warn(
      `[import] ${caseId}: super-timeline copies of noted rows not updated — ${error instanceof Error ? error.message : String(error)}`,
      { caseId },
    );
    return 0;
  }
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
