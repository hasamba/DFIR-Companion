import type { Express, Request, Response } from "express";
import { logActivity } from "../analysis/activityLog.js";
import { DeepPassBudgetError } from "../analysis/ai/deepPassRun.js";
import { deepPassCheckpointSchema, type DeepPassCheckpoint } from "../analysis/deepPass.js";
import type { Job } from "../analysis/jobRegistry.js";
import { parseMinSeverity } from "../analysis/severityFloor.js";
import { getServerLogger } from "../logging/serverLogger.js";
import type { Severity } from "../analysis/stateTypes.js";
import { isAnalystDecisionGate, sendPipelineError } from "./presidioApproval.js";
import type { RouteContext } from "./context.js";
import { CASE_CLOSED_DURING_RUN, CaseClosedDuringRunError, assertStillOpen } from "./caseCloseJobs.js";

/**
 * #2076: name the reads the fallback model answered after the configured model's safety filter
 * stopped them, so the job and the activity log never credit the configured model with them.
 * Empty when the fallback answered nothing.
 */
export function deepPassFallbackNote(result: { batchesOnFallback?: number; fallbackModel?: string }): string {
  return result.batchesOnFallback && result.fallbackModel
    ? `${result.batchesOnFallback} batch(es) read by the fallback model ${result.fallbackModel} after a safety stop`
    : "";
}

/**
 * What the analyst sees when a resume finds its saved progress damaged (#2495). The checkpoint is
 * local saved state, not an AI reply, so the #2459 AI wording would name the wrong cause. The zod
 * issue list goes to the server log instead.
 */
export const DEEP_PASS_CHECKPOINT_UNREADABLE =
  "The saved deep-pass progress could not be read; start the deep pass again.";

interface DeepPassOutcome {
  events: number;
  batches: number;
  observations: number;
  batchesFailed: number;
  batchesOnFallback?: number;
  fallbackModel?: string;
  aborted: boolean;
}

export function registerDeepPassRoutes(app: Express, ctx: RouteContext): void {
  const { store, options } = ctx;

  // The job's warnings: what went unread, and what another model read (#2076).
  const warnJob = async (jobId: string, result: DeepPassOutcome): Promise<void> => {
    if (result.batchesFailed) {
      await options.jobManager?.warn(
        jobId,
        `${result.batchesFailed} batch(es) failed; the result has partial coverage`,
      );
    }
    const note = deepPassFallbackNote(result);
    if (note) await options.jobManager?.warn(jobId, note);
  };

  // "blocked" is in the union because a deep pass ends with synthesize() (deepPassRun.ts), so it
  // inherits the merge gate. Without it this helper could only call a held run an error.
  const aiStatus = (
    caseId: string,
    status: "analyzing" | "idle" | "error" | "blocked",
    detail?: string,
  ): void => {
    options.onAiStatus?.(caseId, {
      status,
      ...(status === "analyzing" ? { phase: "deep-pass" as const } : {}),
      at: new Date().toISOString(),
      ...(detail ? { detail } : {}),
    });
  };

  const recordResult = (caseId: string, minSeverity: Severity, result: DeepPassOutcome): void => {
    const note = deepPassFallbackNote(result);
    void logActivity(options.activityLogStore, options.onActivity, caseId, {
      category: "ai",
      action: "deep-pass",
      detail:
        `deep pass (${minSeverity}+) read ${result.events} event(s) in ${result.batches} batch(es), ` +
        `${result.observations} observation(s)` +
        (result.batchesFailed ? ` — ${result.batchesFailed} batch(es) FAILED (partial coverage)` : "") +
        (note ? ` — ${note}` : "") +
        (result.aborted ? " — CANCELLED, nothing was written" : ""),
    });
  };

  // #2495: a damaged checkpoint fails the resume with a plain sentence; the issues go to the log.
  const readCheckpoint = (
    job: Pick<Job, "id" | "caseId" | "lastCheckpoint">,
  ): DeepPassCheckpoint | undefined => {
    const cursor = job.lastCheckpoint?.cursor;
    if (!cursor) return undefined;
    const parsed = deepPassCheckpointSchema.safeParse(cursor);
    if (parsed.success) return parsed.data;
    getServerLogger().warn(
      `[deep-pass] job ${job.id}: saved checkpoint failed its schema: ${JSON.stringify(parsed.error.issues)}`,
      job.caseId ? { caseId: job.caseId } : undefined,
    );
    throw new Error(DEEP_PASS_CHECKPOINT_UNREADABLE);
  };

  const execute = async (
    job: Pick<Job, "id" | "caseId" | "lastCheckpoint">,
    minSeverity: Severity,
    signal?: AbortSignal,
  ) => {
    if (!options.pipeline || !job.caseId) {
      throw new Error("deep-pass pipeline or case is unavailable");
    }
    const caseId = job.caseId;
    const resumeFrom = readCheckpoint(job);
    return options.pipeline.deepPass(caseId, {
      minSeverity,
      ...(signal ? { signal } : {}),
      ...(resumeFrom ? { resumeFrom } : {}),
      // #3837: a run Close stopped records no failed run row in the closed case.
      stillOpen: () => assertStillOpen(store, caseId, "deep pass"),
      onProgress: (done, total, detail) => {
        options.jobManager?.progress(job.id, done, total, detail);
        aiStatus(caseId, "analyzing", `deep pass (${minSeverity}+) — ${detail}`);
      },
      onCheckpoint: async (checkpoint: DeepPassCheckpoint) => {
        await options.jobManager?.checkpoint(job.id, {
          done: checkpoint.nextBatch,
          total: checkpoint.totalBatches,
          detail: `committed observation batch ${checkpoint.nextBatch}/${checkpoint.totalBatches}`,
          cursor: checkpoint,
        });
      },
    });
  };

  options.jobManager?.registerResumeHandler("deep-pass", async (job, signal) => {
    const minSeverity = parseMinSeverity(job.parameters?.minSeverity);
    if (!minSeverity || minSeverity === "Info" || !job.caseId) {
      throw new Error("saved deep-pass parameters are invalid");
    }
    aiStatus(job.caseId, "analyzing", `resuming deep pass (${minSeverity}+)`);
    let result: DeepPassOutcome;
    try {
      result = await execute(job, minSeverity, signal);
      await warnJob(job.id, result);
    } catch (error) {
      // #2495: without this the pill stayed at "resuming deep pass" after a failed resume.
      // Rethrown so the job manager still marks the job failed.
      const message = String((error as Error).message ?? "");
      if (error instanceof CaseClosedDuringRunError) aiStatus(job.caseId, "idle", message);
      else aiStatus(job.caseId, isAnalystDecisionGate(error) ? "blocked" : "error", message);
      throw error;
    }
    aiStatus(job.caseId, "idle", result.aborted ? "deep pass cancelled — nothing was written" : undefined);
    recordResult(job.caseId, minSeverity, result);
  });

  app.get("/cases/:id/deep-pass/preview", async (req: Request, res: Response) => {
    if (!options.pipeline) {
      return res.status(501).json({ error: "pipeline not configured" });
    }
    const caseId = req.params.id;
    if (!(await store.getCaseMeta(caseId).catch(() => null))) {
      return res.status(404).json({ error: "case not found" });
    }
    try {
      return res.status(200).json(await options.pipeline.deepPassPreview(caseId));
    } catch (error) {
      return res.status(500).json({ error: String((error as Error).message) });
    }
  });

  app.post("/cases/:id/deep-pass", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.pipeline.hasSynthesisProvider()) {
      return res.status(501).json({ error: "AI provider not configured for synthesis" });
    }
    const caseId = req.params.id;
    const caseMeta = await store.getCaseMeta(caseId).catch(() => null);
    if (!caseMeta) return res.status(404).json({ error: "case not found" });
    // #2437: a closed or archived case is refused by the central gate (composition/caseWriteGuard.ts).
    const minSeverity = parseMinSeverity((req.body as { minSeverity?: unknown })?.minSeverity);
    if (!minSeverity || minSeverity === "Info") {
      return res.status(400).json({
        error: "minSeverity must be one of Critical, High, Medium, Low",
      });
    }

    await options.jobManager?.ready();
    const registered = options.jobManager?.register({
      caseId,
      kind: "deep-pass",
      label: `deep pass (${minSeverity}+)`,
      cancellable: true,
      exclusive: true,
      priority: "high",
      resumable: true,
      maxRetries: 2,
      parameters: { minSeverity },
    });
    try {
      await registered?.ready;
      const job = registered ? options.jobManager!.get(registered.jobId)! : { id: "untracked", caseId };
      aiStatus(caseId, "analyzing", `deep pass (${minSeverity}+) — starting`);
      const result = await execute(job, minSeverity, registered?.signal);
      if (registered) await warnJob(registered.jobId, result);
      if (registered) await options.jobManager?.finish(registered.jobId);
      aiStatus(caseId, "idle", result.aborted ? "deep pass cancelled — nothing was written" : undefined);
      recordResult(caseId, minSeverity, result);
      return res.status(200).json(result);
    } catch (error) {
      const message = String((error as Error).message ?? "");
      // #3837: Close stopped the run — nothing recorded, no activity line.
      if (error instanceof CaseClosedDuringRunError) {
        if (registered)
          await options.jobManager?.fail(registered.jobId, error, { code: CASE_CLOSED_DURING_RUN });
        aiStatus(caseId, "idle", message);
        return res.status(409).json({ error: message });
      }
      // FIRST, above the fail() below. Marking a held run `deep_pass_failed` with `retryable: true`
      // would invite a retry that cannot succeed: the gate is on the case, so every retry stops at
      // the same unresolved pair until the analyst merges. Hold the job and report the hold instead.
      if (isAnalystDecisionGate(error)) {
        if (registered) await options.jobManager?.hold(registered.jobId, message);
        aiStatus(caseId, "blocked", message);
        return sendPipelineError(res, error);
      }
      // #2766: by class, not by message text — a provider error that mentions "batches" is not a refusal.
      const overBudget = error instanceof DeepPassBudgetError;
      if (registered) {
        await options.jobManager?.fail(registered.jobId, error, {
          code: overBudget ? "budget_exceeded" : "deep_pass_failed",
          retryable: !overBudget,
        });
      }
      if (overBudget) {
        aiStatus(caseId, "idle", "deep pass not started — raise the severity floor");
        return res.status(400).json({ error: message });
      }
      aiStatus(caseId, "error", message);
      return sendPipelineError(res, error);
    }
  });
}
