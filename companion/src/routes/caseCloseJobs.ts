/**
 * Closing or archiving a case stops the analysis still running on it (#2437, #3776).
 *
 * A synthesis, deep pass or enrichment that was running when the analyst pressed Close used to
 * finish and write its conclusions into the frozen case. Cancelling the job aborts its signal, and
 * the run stops at its next superseded check, before it persists. The route then reports the run
 * as cancelled (499), not as an AI error.
 *
 * Only these job kinds are cancelled (a second look too, #3776). Import, MCP and cloud-collect jobs are left alone: a
 * running import finishes and is recorded (#2404), and a running cloud collection already refuses
 * the close.
 *
 * #3840: a CrowdStrike NG-SIEM search still waiting on Falcon is cancelled too. Once it starts
 * writing its rows it is no longer cancellable and finishes, like an import (#2404); a search whose
 * answer arrives after the close re-checks the case and discards its rows (crowdstrikeSiemImport.ts).
 *
 * #3776: a closed case stays as it was when the analyst closed it. A second opinion, missed-evidence
 * review, containment check or Watson round that was in flight saves nothing once its model comes
 * back: close aborts the second opinion's and Watson's signals (stopInFlightAiRuns), and each run
 * re-checks the case at its commit point (closedDuringRun / assertStillOpen). The analyst gets a 409
 * that says the result was discarded, never a silent loss.
 */
import type { WatsonChatStore } from "../analysis/ai/watson/chatStore.js";
import type { JobManager } from "../analysis/jobManager.js";
import type { JobKind } from "../analysis/jobRegistry.js";
import { watsonRuns } from "../analysis/ai/watson/runRegistry.js";
import { WatsonCancelled } from "../analysis/ai/watson/roundContext.js";
import type { CaseStore } from "../storage/caseStore.js";

// #3776: a second look too. Its re-synthesis stops on the job's signal like any synthesis.
const CONCLUSION_JOB_KINDS: ReadonlySet<JobKind> = new Set<JobKind>([
  "synthesis",
  "deep-pass",
  "enrichment",
  "second-look",
  "siem-search", // #3840: only while waiting on Falcon; non-cancellable once it writes
]);

/**
 * Cancels the case's queued or running conclusion jobs; returns how many were cancelled. Called once the
 * close is saved: it also waits for a Watson note that found the case open, so none lands after the answer.
 */
export async function stopConclusionJobs(
  ctx: {
    readonly options: { readonly jobManager?: JobManager; readonly watsonChatStore?: WatsonChatStore };
  },
  caseId: string,
): Promise<number> {
  await ctx.options.watsonChatStore?.notesWritten(caseId);
  const jobManager = ctx.options.jobManager;
  if (!jobManager) return 0;
  const targets = jobManager
    .list(caseId)
    .filter(
      (job) =>
        CONCLUSION_JOB_KINDS.has(job.kind) &&
        job.cancellable &&
        (job.status === "queued" || job.status === "running"),
    );
  let stopped = 0;
  for (const job of targets) {
    const result = await jobManager.cancel(job.id).catch(() => ({ ok: false }));
    if (result.ok) stopped += 1;
  }
  return stopped;
}

/** The job failure code of a run whose case was closed or archived while it ran (#3776). */
export const CASE_CLOSED_DURING_RUN = "case_closed";

/** What the analyst reads when a run's result was discarded because the case was closed. */
export function closedDuringRunMessage(what: string): string {
  return `The case was closed or archived while the ${what} ran, so its result was discarded. Reopen the case and run it again.`;
}

/** A run reached its commit point on a case that was closed or archived while it ran (#3776). */
export class CaseClosedDuringRunError extends Error {
  constructor(what: string) {
    super(closedDuringRunMessage(what));
    this.name = "CaseClosedDuringRunError";
  }
}

/**
 * True when the case is closed or archived now, or its folder is gone (archived out of the active
 * list, or deleted): a save would write a frozen case or recreate a folder nobody owns. Unreadable
 * metadata is not refused, as in isFrozenCase.
 */
async function frozenOrGone(store: CaseStore, caseId: string): Promise<boolean> {
  const meta = await store.getCaseMeta(caseId).catch(() => undefined);
  if (meta === undefined) return false;
  return meta === null || meta.status === "closed" || meta.status === "archived";
}

/** The refusal text when the case is now closed, archived or gone, else null. */
export async function closedDuringRun(
  store: CaseStore,
  caseId: string,
  what: string,
): Promise<string | null> {
  return (await frozenOrGone(store, caseId)) ? closedDuringRunMessage(what) : null;
}

/** Throws CaseClosedDuringRunError when the case is now closed, archived or gone. */
export async function assertStillOpen(store: CaseStore, caseId: string, what: string): Promise<void> {
  if (await frozenOrGone(store, caseId)) throw new CaseClosedDuringRunError(what);
}

/** The note a Watson round leaves when close stopped it: not the analyst's Stop. */
export const WATSON_CASE_CLOSED_TEXT =
  "Watson stopped this answer because the case was closed or archived. Its reply was discarded.";

// The second-opinion runs in flight on each case, memory only. Close and archive abort them, so a
// pass-0 re-synthesis stops before it persists and no further model is paid for (#3776).
const closeAbortable = new Map<string, ReadonlySet<AbortController>>();

/** Registers a run that close and archive abort. `end()` removes it; call it when the run ends. */
export function abortOnClose(caseId: string): { readonly signal: AbortSignal; end(): void } {
  const controller = new AbortController();
  closeAbortable.set(caseId, new Set([...(closeAbortable.get(caseId) ?? []), controller]));
  return {
    signal: controller.signal,
    end: () => {
      const rest = [...(closeAbortable.get(caseId) ?? [])].filter((c) => c !== controller);
      if (rest.length) closeAbortable.set(caseId, new Set(rest));
      else closeAbortable.delete(caseId);
    },
  };
}

/** Aborts the case's Watson rounds and second-opinion runs; returns how many it newly aborted. */
export function stopInFlightAiRuns(caseId: string): number {
  const live = [...(closeAbortable.get(caseId) ?? [])].filter((c) => !c.signal.aborted);
  for (const c of live) c.abort();
  return live.length + watsonRuns.cancel(caseId, () => new WatsonCancelled(WATSON_CASE_CLOSED_TEXT));
}

/**
 * The post-model check for an analyst-pressed AI read (#3959). It refuses only a case that was open at
 * the press and is closed now: a case already closed at the press may still run these reads (#2437
 * allowlist), so their activity line stands. Call this BEFORE the model; call what it returns after.
 */
export async function openAtPress(
  store: CaseStore,
  caseId: string,
  what: string,
): Promise<() => Promise<void>> {
  if (await frozenOrGone(store, caseId)) return async () => undefined;
  return () => assertStillOpen(store, caseId, what);
}
