/**
 * The grading an import's rows get AFTER the tagger and BEFORE demote (CLAUDE.md §7: merge-all →
 * tagger → this → demote). One function, so the live settle (routes/importSettle.ts), the resumed
 * import (routes/importRecovery.ts) and the re-grade and recovery paths (routes/importRegrade.ts
 * `finishRegrade`) cannot grade the same rows differently (#4072, #4080).
 */
import type { ForensicRowStore } from "../analysis/forensicRows.js";
import type { InvestigationState } from "../analysis/stateTypes.js";
import { getServerLogger } from "../logging/serverLogger.js";
import { gradeCapsScoped, type CapCandidates } from "./importSettleCap.js";
import { gradeDeletionHandles } from "./importSettleDeletion.js";
import { flagLookalikeCandidates } from "./importSettleLookalike.js";
import { huntSettlePaged } from "./importSettlePaged.js";
import type { RunExclusive } from "./importSettleRows.js";

export interface PostTaggerRows {
  /** The import's own rows (and any a re-grade finished): what the handle pass and the hunt summary read. */
  addedIds: readonly string[];
  /** More rows the deletion-handle step alone pairs over (a sweep cut short by its budget). */
  handleIds?: readonly string[];
  /** The import's new accounts and group members (row id → name). */
  lookalike: ReadonlyMap<string, string>;
  /** The rows each cap reads: the import's own and the older ones it touched. */
  caps: CapCandidates;
  /** A rename or collector identity changed: the caps re-read old rows too. */
  scanAll: boolean;
}

/** Returns how many rows the build-time cap changed, and whether any step changed anything. */
export async function gradeAfterTagger(
  store: ForensicRowStore,
  lock: RunExclusive,
  caseId: string,
  ledger: Pick<InvestigationState, "hostRenames">,
  rows: PostTaggerRows,
): Promise<{ capped: number; changed: boolean }> {
  // Case-account look-alikes (#1971): after the tagger, before the caps. Scans only when this import
  // added a new account or group member.
  const lookalikes = await lock(caseId, () => flagLookalikeCandidates(store, caseId, rows.lookalike));
  // Handle context for a deletion (#3920): the Info 4656 / 4660 tied to a DELETE 4663 rise to Low.
  const handleIds = rows.handleIds ? [...new Set([...rows.addedIds, ...rows.handleIds])] : rows.addedIds;
  const handleRaised = await gradeDeletionHandles(store, lock, caseId, handleIds);
  // Merge-all → tagger → CAP → demote (#1529). The tagger has had its one promotion window above;
  // now the rows inside a corroborated provisioning window are capped at Low with a stated reason,
  // before demote decides what leaves the forensic timeline.
  // Off every rename chain, the cap can only change a row that already carries a cap mark (the
  // tagger never writes one), so only such rows of this import's own are handed on.
  // Lab setup (#1946): a file copied in through a hypervisor drag-and-drop folder is capped at Medium.
  // Defender engine start-up (#2084): the Info start-up rows are still here; demote is next.
  const caps = await gradeCapsScoped(store, lock, caseId, ledger, {
    scanAll: rows.scanAll,
    candidates: rows.caps,
  });
  // Hunt grading (#2670): a hunt case records this import's rows (Info still here) as host counts and
  // writes one summary entry per graded program. Reads no raw record; changes no imported row.
  // In pages of the added ids (#2713, importSettlePaged.ts), each page read under the state lock.
  const hunt = await huntSettlePaged(store, lock, caseId, rows.addedIds, (e) =>
    getServerLogger().warn(`[hunt] ${caseId}: grading skipped: ${e.message}`, { caseId }),
  );
  return {
    capped: caps.capped,
    changed: lookalikes + handleRaised + caps.capped + caps.labCapped + caps.engineBoot + hunt > 0,
  };
}
