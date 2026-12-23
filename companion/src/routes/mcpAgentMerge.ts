import { restateAiReadingRows } from "../analysis/aiPartnerRestate.js";
import { mergeDelta, type WindowContext } from "../analysis/stateMerge.js";
import { foldedIntoImported, withAiExtraction, withoutStoredRowUpdates } from "../analysis/aiRows.js";
import type { AnalysisDelta } from "../analysis/responseSchema.js";
import type { IOC } from "../analysis/stateTypes.js";
import type { McpImportCounts } from "../integrations/mcp/mcpReportStore.js";
import { withDistinctBareHosts } from "../analysis/hostDuplicateDismissals.js";
import { IocAttributionStore } from "../analysis/iocAttributionStore.js";
import {
  readAttackerAddresses,
  reconcileRaises,
  withoutEchoedRaise,
} from "../analysis/attackerRaiseMerge.js";
import type { RouteContext } from "./context.js";
import { runUnfrozenExclusive } from "./importCaseGuard.js";

/** What the merge needs from the route context (a RouteContext fits). */
export type AgentMergeDeps = Pick<
  RouteContext,
  "store" | "options" | "importLock" | "runStateExclusive" | "pushImportCheckpoint" | "serverLogger"
>;

/** The agent run was cancelled while its merge waited for the case (#3328): nothing was written. */
export class AgentMergeCancelledError extends Error {
  constructor() {
    super("the agent run was cancelled before its findings were merged");
  }
}

/**
 * A direct run's cancel (#3328). `closeCancel` closes the job's Cancel; it is called right before the
 * signal is checked, in one synchronous turn, so a cancel either landed already or is refused until
 * the commit is done (the Second Look promotion's guard, routes/secondLook.ts guardPromotion).
 */
export interface AgentMergeCancel {
  signal?: AbortSignal;
  closeCancel?: () => void;
}

/**
 * Existing IOCs whose persisted row the merge changed (#3328) — a note, an alias, a source link. Read
 * from the before/after rows, not the delta: a delta that only annotates an IOC adds nothing, and
 * the checkpoint and the report must still count it.
 */
function changedIocs(before: readonly IOC[], after: readonly IOC[]): number {
  const prior = new Map(before.map((ioc) => [ioc.id, JSON.stringify(ioc)] as const));
  return after.filter((ioc) => prior.has(ioc.id) && prior.get(ioc.id) !== JSON.stringify(ioc)).length;
}

/**
 * Merge an agent's delta into case state, with an undo checkpoint. A row it rewrites names the agent (#2141).
 * Goes through mergeDelta — the same path every other AI response takes — rather than the import
 * chain, because a delta is already findings/IOCs/events and has no file format to detect. The
 * delta was schema-validated and stripped of `extractedFrom` in the runner: everything the agent
 * saw came from tool output, which is untrusted.
 *
 * #3328: one ordered commit, in the order Import Undo takes its locks (analysis/importUndo.ts
 * runUndoStep). The import lock is held across the whole commit, so the checkpoint covers only this
 * merge and lands in order with every import's — an Undo cannot run between the save and the push.
 * Inside it, the state section re-checks the case on entry: a case closed or archived while the merge
 * waited throws CaseFrozenWhileWaitingError. Once its reads are done it closes Cancel and checks the
 * signal in the same turn: a cancelled run throws AgentMergeCancelledError before anything is
 * written, and a later cancel is refused through the save and the checkpoint. The import lock is not reentrant: this
 * must never call the streamed ingest, which takes it itself.
 */
export async function applyAgentDelta(
  deps: AgentMergeDeps,
  caseId: string,
  serverLabel: string,
  delta: AnalysisDelta,
  cancel: AgentMergeCancel = {},
): Promise<McpImportCounts> {
  const { signal } = cancel;
  const { options } = deps;
  const stateStore = options.stateStore;
  if (!stateStore) throw new Error("state store not configured");
  const { merged, counts } = await deps.importLock.runExclusive(caseId, async () => {
    // #3319: one read-modify-write under the case state lock, so an analyst edit or a synthesis
    // result saved at the same moment is not overwritten by a merge of an older snapshot.
    const { before, next } = await runUnfrozenExclusive(
      deps,
      caseId,
      async () => {
        if (signal?.aborted) throw new AgentMergeCancelledError();
        const loaded = await stateStore.load(caseId);
        // Stamped once the lock is held, so a writer queued ahead cannot leave updatedAt moving back.
        const window: WindowContext = {
          windowSequence: 0,
          timestamp: new Date().toISOString(),
          sourceScreenshots: [],
          changeSource: `MCP agent: ${serverLabel}`,
        };
        // The analyst's "different hosts" decisions refuse their joins here too (#3248).
        const mergeCtx = await withDistinctBareHosts(options.hostDuplicateDismissalStore, caseId, window);
        const addresses = await readAttackerAddresses(new IocAttributionStore(deps.store), caseId);
        // No await between these two lines: that is what makes them atomic with a cancel.
        cancel.closeCancel?.();
        if (signal?.aborted) throw new AgentMergeCancelledError();
        // #4064: the agent creates rows of its own and updates none that are stored.
        const allowed = withoutStoredRowUpdates(delta, loaded.forensicTimeline);
        const stamped = withAiExtraction(allowed.delta, "agent");
        // #4029: what the agent only repeats of a label raise is not a grade it gave.
        const own = withoutEchoedRaise(stamped, loaded.forensicTimeline, "agent");
        const merged = mergeDelta(loaded, own, mergeCtx);
        const result = addresses
          ? { ...merged, forensicTimeline: reconcileRaises(merged.forensicTimeline, addresses) }
          : merged;
        await stateStore.save(result);
        // #4077: a rule may have raised a stored row because of one of the agent's.
        const copies = options.superTimelineStore;
        if (await restateAiReadingRows(copies, caseId, result.forensicTimeline, loaded.forensicTimeline))
          options.onSuperTimeline?.(caseId);
        // Counts only: ids and text in these rows are whatever the agent wrote.
        const folded = foldedIntoImported(stamped, result);
        if (allowed.refused || folded)
          deps.serverLogger.warn(
            `[mcp-agent] ${caseId}: ignored ${allowed.refused} change(s) to stored timeline rows; ` +
              `${folded} row(s) matched imported rows and changed none of their content`,
          );
        return { before: loaded, next: result };
      },
      "merging an agent's findings",
    );
    const beforeFindingIds = new Set(before.findings.map((finding) => finding.id));
    const added: McpImportCounts = {
      addedFindings: next.findings.length - before.findings.length,
      updatedFindings: delta.findings.filter((finding) => beforeFindingIds.has(finding.id)).length,
      addedIocs: next.iocs.length - before.iocs.length,
      updatedIocs: changedIocs(before.iocs, next.iocs),
      addedEvents: next.forensicTimeline.length - before.forensicTimeline.length,
      updatedEvents: 0, // #4064: an agent never updates a stored row
    };
    // Still inside the import section, so no other import's checkpoint can land between the save
    // and this push. pushImportCheckpoint takes no import lock of its own.
    if (Object.values(added).some((count) => count > 0)) {
      await deps.pushImportCheckpoint(caseId, before, `MCP agent: ${serverLabel}`, next);
    }
    return { merged: next, counts: added };
  });
  options.onState?.(merged);
  return counts;
}
