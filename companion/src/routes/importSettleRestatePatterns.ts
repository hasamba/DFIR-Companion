// The settle half of #4043 (analysis/patternRowRestate.ts): after an import, restate the super copy
// of every derived sign-in row it wrote. Added rows too, not only touched ones: an Undo leaves the
// super copy behind, so a row built again is new to the forensic timeline and the append skips it.

import { SCAN_PAGE_ROWS, type ForensicRowStore } from "../analysis/forensicRows.js";
import { isPatternRowId, planPatternRestate, type PatternCopyStore } from "../analysis/patternRowRestate.js";
import { getServerLogger } from "../logging/serverLogger.js";
import type { SettleScope } from "./importSettleRows.js";

// Unknown touched rows (a lost journal): every row is a candidate.
async function writtenIds(store: ForensicRowStore, caseId: string, scope: SettleScope): Promise<string[]> {
  const ids = new Set(scope.addedIds.filter(isPatternRowId));
  if (!scope.touchedKnown) {
    for await (const batch of store.forensicTimelineBatches(caseId, { limit: SCAN_PAGE_ROWS }))
      for (const e of batch) if (isPatternRowId(e.id)) ids.add(e.id);
  }
  for (let i = 0; i < scope.touchedRowIds.length; i += SCAN_PAGE_ROWS) {
    const page = await store.forensicRowsByRowId(caseId, scope.touchedRowIds.slice(i, i + SCAN_PAGE_ROWS));
    for (const r of page) if (isPatternRowId(r.event.id)) ids.add(r.event.id);
  }
  return [...ids];
}

/**
 * Restate the copies of `ids`. Returns how many super rows were rewritten. Non-fatal, like every
 * super-timeline write of a settle: a failure is logged and the next import that writes the row
 * restates it.
 */
export async function restatePatternIds(
  forensic: ForensicRowStore,
  superStore: Partial<PatternCopyStore> | undefined,
  caseId: string,
  ids: () => Promise<readonly string[]> | readonly string[],
): Promise<number> {
  const { get, rehome } = superStore ?? {};
  if (!get || !rehome) return 0;
  const copies: PatternCopyStore = { get: get.bind(superStore), rehome: rehome.bind(superStore) };
  try {
    const wanted = (await ids()).filter(isPatternRowId);
    if (!wanted.length) return 0;
    const rows = (await forensic.forensicRowsById(caseId, wanted)).map((r) => r.event);
    const { after } = await planPatternRestate(copies, caseId, rows);
    return after.length ? await copies.rehome(caseId, after) : 0;
  } catch (error) {
    getServerLogger().warn(
      `[import] ${caseId}: super-timeline copies of derived sign-in rows not updated — ${error instanceof Error ? error.message : String(error)}`,
      { caseId },
    );
    return 0;
  }
}

/** The normal settle: the rows it added or touched. */
export const restatePatternCopies = (
  forensic: ForensicRowStore,
  superStore: Partial<PatternCopyStore> | undefined,
  caseId: string,
  scope: SettleScope,
): Promise<number> =>
  restatePatternIds(forensic, superStore, caseId, () => writtenIds(forensic, caseId, scope));

/** A settle that did not finish (#2890): a rebuilt row keeps its older stamp, so go by source. */
export const restatePatternsOfSources = (
  forensic: ForensicRowStore,
  superStore: Partial<PatternCopyStore> | undefined,
  caseId: string,
  sources: ReadonlySet<string>,
): Promise<number> =>
  restatePatternIds(forensic, superStore, caseId, async () => {
    const ids: string[] = [];
    for await (const batch of forensic.forensicTimelineBatches(caseId, { limit: SCAN_PAGE_ROWS }))
      for (const e of batch)
        if (isPatternRowId(e.id) && e.sourceScreenshots.some((s) => sources.has(s))) ids.push(e.id);
    return ids;
  });
