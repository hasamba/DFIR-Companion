import { orWarn, type SynthMetaStore } from "../synthMeta.js";
import type { Finding, InvestigationState } from "../stateTypes.js";
import { SYNTHESIS_OWED_REASON } from "../aiState.js";
import { activeAiPreview } from "./aiPreviewScope.js";
import { AUTO_FINDING_ID_PREFIX } from "../responseSchema.js";
import type { PipelineOptions } from "./pipelineOptions.js";

const CLEARED = 'the cleared "conclusions out of date" mark';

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
  cases?: Pick<PipelineOptions, "stateStore" | "stateLock">,
): Promise<InvestigationState> {
  const state =
    cases && recordsSkip(opts) ? await dropUnsupportedAutoFindings(cases, caseId, loaded) : loaded;
  if (recordsSkip(opts) && state.findings.length === 0)
    meta && (await orWarn(meta, caseId, CLEARED, meta.clearOutOfDate(caseId, startRevision)));
  opts.onSkip?.("empty-timeline");
  return state;
}

/**
 * An open automatic finding stands only for the rows it cites, and a run with rows rebuilds them all. With
 * no row left (the last raised row went when its attacker label was removed, #4029) nothing would ever
 * take it away. One the analyst dismissed or worked on stays, and so does every other finding.
 */
async function dropUnsupportedAutoFindings(
  cases: Pick<PipelineOptions, "stateStore" | "stateLock">,
  caseId: string,
  loaded: InvestigationState,
): Promise<InvestigationState> {
  const stale = (f: Finding): boolean => f.id.startsWith(AUTO_FINDING_ID_PREFIX) && f.status === "open";
  if (!loaded.findings.some(stale)) return loaded;
  const write = async (): Promise<InvestigationState> => {
    const latest = await cases.stateStore.load(caseId);
    if (latest.forensicTimeline.length) return latest; // rows arrived meanwhile: the next run judges them
    const next = { ...latest, findings: latest.findings.filter((f) => !stale(f)) };
    await cases.stateStore.save(next);
    return next;
  };
  return cases.stateLock ? cases.stateLock.runExclusive(caseId, write) : write();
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
  if (recordsSkip(opts))
    meta &&
      (await orWarn(
        meta,
        caseId,
        CLEARED,
        meta.clearOutOfDate(caseId, startRevision, SYNTHESIS_OWED_REASON),
      ));
  return loaded;
}

// #3902: a preview records nothing — clearing the marker is a case write the read-only scope refuses.
function recordsSkip(opts: { dryRun?: boolean }): boolean {
  return !opts.dryRun && !activeAiPreview();
}
