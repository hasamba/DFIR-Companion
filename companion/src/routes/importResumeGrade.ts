/**
 * The post-tagger grading of a resumed import (#4072). Its handler settles inline, so it picks the rows
 * here and hands them to the live settle's own stage (importSettleGrade.ts).
 *
 * The rows are read from the whole timeline, not from the resume's stamp: a row the interrupted attempt
 * had already stamped was never graded either. The caps read every row carrying this file (the older
 * rows it corroborated too, as a live settle's touched rows). The look-alike, deletion-handle and hunt
 * steps read only the file's own rows: sourced by it alone, neither promoted nor manual.
 */
import { SCAN_PAGE_ROWS, type ForensicRowStore } from "../analysis/forensicRows.js";
import { toImportBaseline } from "../analysis/importBaseline.js";
import type { ForensicEvent, InvestigationState } from "../analysis/stateTypes.js";
import { gradeAfterTagger } from "./importSettleGrade.js";
import { collector, emptyCandidates } from "./importSettlePaged.js";
import { renameLedgerChanged } from "./importSettleRehomeSuper.js";
import { isForeignToImport, runUnlocked, type RunExclusive } from "./importSettleRows.js";

export async function gradeResumedRows(
  deps: { stateStore: ForensicRowStore; runStateExclusive?: RunExclusive },
  caseId: string,
  storedName: string,
  before: InvestigationState,
): Promise<void> {
  const store = deps.stateStore;
  const lock = deps.runStateExclusive ?? runUnlocked;
  const rows = await lock(caseId, async () => {
    const ledger = store.loadOverviewWithoutIocs
      ? await store.loadOverviewWithoutIocs(caseId)
      : await store.loadOverview(caseId);
    const candidates = emptyCandidates();
    const collect = collector(ledger);
    const addedIds: string[] = [];
    for await (const page of store.forensicTimelineBatches(caseId, { limit: SCAN_PAGE_ROWS }))
      for (const e of page) {
        if (!e.sourceScreenshots.includes(storedName)) continue;
        const own = isOwnRow(e, storedName);
        if (own) addedIds.push(e.id);
        collect(candidates, e, own);
      }
    return { ledger, candidates, addedIds };
  });
  await gradeAfterTagger(store, lock, caseId, rows.ledger, {
    addedIds: rows.addedIds,
    lookalike: rows.candidates.lookalike,
    caps: rows.candidates,
    scanAll: renameLedgerChanged(toImportBaseline(before).overview, rows.ledger),
  });
}

const isOwnRow = (e: ForensicEvent, storedName: string): boolean =>
  !e.promotedAt && !isForeignToImport(e, undefined) && e.sourceScreenshots.every((s) => s === storedName);
