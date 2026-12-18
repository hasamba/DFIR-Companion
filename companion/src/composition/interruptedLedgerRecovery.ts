/**
 * Start-up rollback of an import whose rows reached the case but whose record ledger never committed
 * (#3778). Runs before the start-up re-grade (composition/ungradedRecovery.ts), which would otherwise
 * stamp and grade those rows as if the import had finished.
 *
 * WHY. A ledger-gated import (Hayabusa, Chainsaw, Wazuh, SIEM, firewall, flow and cloud logs — every
 * settleCloudRecords caller) saves its merge first and writes the record ledger after it, in a separate
 * write (analysis/ingest/cloudRecordIngest.ts). A process killed in that window leaves rows with no
 * ledger entries, so importing the same file again (the drop folder does it on its own: the file is
 * still in drop/) sees every record as new, and correlation keeps the two imports' groups apart on
 * purpose (#3361). The case ends with every row twice. Removing the rows of such an import is the
 * #1480 rule — a failed run leaves nothing behind — and the re-import adds them once.
 *
 * WHAT IT REMOVES, and nothing else. A forensic row that is
 *   - still marked for the content tagger (its import never finished, analysis/gradeMark.ts),
 *   - not stamped with an import batch (the settle stamps after the ledger write, so a stamped row's
 *     import got past it: its ledger was written, or its failure was reported),
 *   - came from that one import alone: exactly one stored file in its sources. A row the crashed
 *     import folded into (an earlier import's row, or a Chainsaw row a Hayabusa row met, #688) also
 *     names the earlier file and is never removed, even though the fold gave it the new group, and
 *   - carries a record-ledger group whose batch has no ledger row (by its id, or any batch under its
 *     stored file name: a streamed cloud import's batch is "<id>.<random>"), and no member rows.
 * Fails closed: no record store, or a ledger that cannot be read, keeps every row.
 *
 * Reads the forensic timeline and the record ledger only; never the super-timeline.
 */
import { forensicGradePendingIds, gradeProbe } from "../analysis/gradeMark.js";
import type { CloudRecordStore } from "../analysis/cloudRecordStore.js";
import type { ForensicRowStore } from "../analysis/forensicRows.js";
import { logActivity } from "../analysis/activityLog.js";
import { getServerLogger } from "../logging/serverLogger.js";
import type { RouteContext } from "../routes/context.js";
import { rowPages, runUnlocked, type RunExclusive } from "../routes/importSettleRows.js";

// "log-<batch>:<hex>", "log-hayabusa.<batch>:<hex>", "log-chainsaw.<batch>:<hex>" (logLedgerGroup.ts)
// or a cloud importer's "<batch>:<hex>" (cloudRecordIngest.ts recordProvenance): 24 hex characters.
const LEDGER_GROUP = /^(?:log-(?:hayabusa\.|chainsaw\.)?)?([^:]+):[0-9a-f]{24}$/;

/** The record-ledger batch (the import's id prefix) an event's provenance group names, if it is one. */
export function ledgerBatchOfGroup(group: string | undefined): string | undefined {
  return group ? LEDGER_GROUP.exec(group)?.[1] : undefined;
}

export interface InterruptedImport {
  batch: string;
  label: string; // the import's stored file name
  rows: number;
}

export interface InterruptedLedgerDeps {
  stateStore: ForensicRowStore;
  cloudRecordStore?: Pick<CloudRecordStore, "committedBatches" | "claimBatches" | "pageMembers">;
  runStateExclusive?: RunExclusive;
}

interface Candidate {
  label: string;
  group: string;
  rowIds: number[];
}

async function candidatesOf(
  store: ForensicRowStore,
  caseId: string,
  markedIds: readonly string[],
): Promise<Map<string, Candidate>> {
  const byBatch = new Map<string, Candidate>();
  for await (const rows of rowPages(store, caseId, markedIds))
    for (const { rowId, event: e } of rows) {
      const group = e.sourceRecords?.group;
      const batch = ledgerBatchOfGroup(group);
      if (!batch || !group || e.importBatchId || e.gradePending !== true || e.sourceScreenshots.length !== 1)
        continue;
      const entry = byBatch.get(batch) ?? { label: e.sourceScreenshots[0] ?? batch, group, rowIds: [] };
      byBatch.set(batch, { ...entry, rowIds: [...entry.rowIds, rowId] });
    }
  return byBatch;
}

/** One case: remove the rows of every import whose ledger never committed. Caller holds the section. */
export async function rollBackInterruptedImports(
  deps: InterruptedLedgerDeps,
  caseId: string,
): Promise<InterruptedImport[]> {
  const ledger = deps.cloudRecordStore;
  if (!ledger) return [];
  const marked = await forensicGradePendingIds(deps.stateStore, caseId);
  if (!marked.length) return [];
  const candidates = await candidatesOf(deps.stateStore, caseId, marked);
  if (!candidates.size) return [];
  const committed = await ledger.committedBatches(caseId, [...candidates.keys()]);
  const lost: Array<[string, Candidate]> = [];
  for (const [batch, c] of candidates) {
    if (committed.has(batch) || (await ledger.claimBatches(caseId, c.label)).length) continue;
    // Members are written after the ledger rows: any member means the ledger did commit.
    if ((await ledger.pageMembers(caseId, c.group, { limit: 1 })).total > 0) continue;
    lost.push([batch, c]);
  }
  if (!lost.length) return [];
  const lock = deps.runStateExclusive ?? runUnlocked;
  await lock(caseId, () =>
    deps.stateStore.deleteForensicRows(
      caseId,
      lost.flatMap(([, c]) => c.rowIds),
    ),
  );
  return lost.map(([batch, c]) => ({ batch, label: c.label, rows: c.rowIds.length }));
}

const noticeOf = (i: InterruptedImport): string =>
  `Import ${i.label} was interrupted by a restart before it finished; its ${i.rows} row(s) were removed. ` +
  `Import the file again (a file still in the drop folder is imported again on its own).`;

/**
 * The start-up pass for one case: one probe, then (only when rows are marked) the rollback inside the
 * case's import section, one WARN and one activity line per removed import. Never rejects.
 */
export async function rollBackInterruptedCase(
  ctx: RouteContext,
  deps: InterruptedLedgerDeps,
  caseId: string,
): Promise<void> {
  const log = getServerLogger();
  try {
    if (!deps.cloudRecordStore || !(await gradeProbe(deps.stateStore, caseId)).marked) return;
    const lost = await ctx.importLock.runExclusive(caseId, () => rollBackInterruptedImports(deps, caseId));
    for (const i of lost) {
      log.warn(`[import] ${caseId}: ${noticeOf(i)}`, { caseId });
      await logActivity(ctx.options.activityLogStore, ctx.options.onActivity, caseId, {
        category: "import",
        action: "import-interrupted",
        detail: noticeOf(i),
        outcome: "error",
      });
    }
  } catch (err) {
    log.warn(
      `[import] ${caseId}: could not check for imports a restart interrupted; their rows are kept: ` +
        `${(err as Error)?.message ?? String(err)}`,
      { caseId },
    );
  }
}
