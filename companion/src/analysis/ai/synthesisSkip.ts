import type { SynthMetaStore } from "../synthMeta.js";
import type { InvestigationState } from "../stateTypes.js";
import { SYNTHESIS_OWED_REASON } from "../aiState.js";
import { activeAiPreview } from "./aiPreviewScope.js";

/** Why a synthesis stopped before any model call (#1676). */
export type SynthesisSkipReason = "empty-timeline";

/**
 * Nothing to synthesize: the forensic timeline is empty (#1676). No model call and no run record.
 * When the case also holds no findings, its empty conclusions match the case, so the #1599
 * "conclusions out of date" marker is cleared — otherwise pressing Re-synthesize left it in place.
 * Findings left from an earlier run are stale, so then the marker stays. A dry run writes nothing,
 * and neither does a preview (#3902).
 */
export async function skipEmptyTimeline(
  meta: SynthMetaStore | undefined,
  caseId: string,
  loaded: InvestigationState,
  startRevision: number,
  opts: { dryRun?: boolean; onSkip?: (reason: SynthesisSkipReason) => void },
): Promise<InvestigationState> {
  if (recordsSkip(opts) && loaded.findings.length === 0) await meta?.clearOutOfDate(caseId, startRevision);
  opts.onSkip?.("empty-timeline");
  return loaded;
}

/**
 * #3818: the inputs match the last run, so no model call. An automatic kick marked a synthesis as owed
 * before this run read its start revision; that debt is paid, so clear the owed marker (only that
 * reason — a failure or AI-off marker says something this skip did not fix). A dry run or a preview
 * writes nothing.
 */
export async function skipUnchanged(
  meta: SynthMetaStore | undefined,
  caseId: string,
  loaded: InvestigationState,
  startRevision: number,
  opts: { dryRun?: boolean },
): Promise<InvestigationState> {
  if (recordsSkip(opts)) await meta?.clearOutOfDate(caseId, startRevision, SYNTHESIS_OWED_REASON);
  return loaded;
}

// #3902: a preview records nothing — clearing the marker is a case write the read-only scope refuses.
function recordsSkip(opts: { dryRun?: boolean }): boolean {
  return !opts.dryRun && !activeAiPreview();
}
