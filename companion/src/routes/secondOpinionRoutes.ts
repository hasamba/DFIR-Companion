import type { Express, Request, Response } from "express";
import { CaseKeyedSet } from "../storage/caseKeyedState.js";
import { logActivity } from "../analysis/activityLog.js";
import { PresidioApprovalRequired } from "../analysis/presidio.js";
import { isAnalystDecisionGate, sendPipelineError } from "./presidioApproval.js";
import { markAiBudgetUnspent } from "../http/rateLimiter.js";
import type { RouteContext } from "./context.js";
import type { SecondOpinion } from "../analysis/secondOpinion.js";
import type { Finding } from "../analysis/stateTypes.js";
import { freshDeltas, markUnappliedDecisions } from "../analysis/secondOpinionTargets.js";
import { markReopenedDecisions } from "../analysis/secondOpinionReopen.js";
import type { SynthesisSkipReason } from "../analysis/ai/synthesisSkip.js";
import {
  CASE_CLOSED_DURING_RUN,
  CaseClosedDuringRunError,
  abortOnClose,
  assertStillOpen,
} from "./caseCloseJobs.js";

const EMPTY_TIMELINE: SynthesisSkipReason = "empty-timeline";
const NOTHING_TO_REVIEW = "nothing to review — import evidence and synthesize the case first";
const SECOND_OPINION = "second opinion";

/**
 * The Second LLM Opinion routes (#116): the two-model run, the saved record, the analyst's
 * accept/reject, and the referee-only re-run (#1587).
 *
 * Moved out of routes/aiSynthesis.ts, whose file-size ledger had one line of headroom left. Called
 * from registerAiSynthesisRoutes at the position these routes always held, so the express stack
 * order is unchanged (tests/architecture/route-inventory.json pins it).
 */
export function registerSecondOpinionRoutes(app: Express, ctx: RouteContext): void {
  const { options } = ctx;
  const running = new CaseKeyedSet(() => ctx.store.casesRoot); // in flight (#1753), per incarnation (#1866)

  // #1590 — every record the panel receives marks the accepted decisions that match no finding
  // now, against the case as it is at this moment, so none of them is skipped silently.
  async function marked(caseId: string, record: SecondOpinion | null, findings?: readonly Finding[]) {
    if (!record) return record;
    const current = findings ?? (await options.stateStore?.load(caseId))?.findings;
    // #1972 — and the accepted decisions the primary model's new call has reopened.
    return current ? markReopenedDecisions(markUnappliedDecisions(record, current), current) : record;
  }

  // Second LLM opinion (issue #116): run a DIFFERENT model over the same case (independent
  // re-synthesis + reconcile) and surface where it disagrees, for analyst QA. On-demand, two
  // text-only AI calls; NON-DESTRUCTIVE — the deltas are stored, not applied, until the analyst
  // accepts them per item. 501 when no second-opinion model is configured (DFIR_AI_SECOND_OPINION_MODEL).
  app.post("/cases/:id/second-opinion", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.secondOpinionEnabled) {
      return res
        .status(501)
        .json({ error: "second-opinion model not configured — set DFIR_AI_SECOND_OPINION_MODEL" });
    }
    const caseId = req.params.id;
    // #1753 — one run per case. Checked and claimed in the same synchronous turn, before any await,
    // so two clicks at once cannot both pass; a second run would overwrite the first one's result.
    if (running.has(caseId)) {
      return res.status(409).json({ error: "a second opinion is already running for this case" });
    }
    running.add(caseId);
    try {
      return await runSecondOpinion(req, res, caseId);
    } finally {
      running.delete(caseId);
    }
  });

  // #1753 — the run is a job for its whole length (model A refresh, model B, referee). Every "is this
  // case busy?" answer — the jobs chip, GET /ai-state, the out-of-date marker — is derived from jobs;
  // without one the pill read "idle" mid-run. Not cancellable by the analyst: only Close and archive
  // abort its signal (#3776), and a Cancel that let the referee keep running would be a lie. No
  // model is pinned: A, B and the referee may all differ, so no single model describes the job.
  async function runSecondOpinion(req: Request, res: Response, caseId: string) {
    const deepReasoning = (req.body as { deepReasoning?: unknown })?.deepReasoning === true;
    const label = deepReasoning ? "second opinion (deep reasoning)" : "second opinion";
    await options.jobManager?.ready();
    const job = options.jobManager?.register({ caseId, kind: "second-opinion", label, priority: "high" });
    // #3776: close and archive abort this signal; the run re-checks the case before it saves.
    const closeStop = abortOnClose(caseId);
    const stillOpen = async () => {
      if (closeStop.signal.aborted) throw new CaseClosedDuringRunError(SECOND_OPINION);
      await assertStillOpen(ctx.store, caseId, SECOND_OPINION);
    };
    try {
      // Queued behind an import or synthesis on this case? The jobs chip shows the queued row; the
      // pill keeps the status of the job that holds the slot until this one really starts.
      await job?.ready;
      // #1769 — an empty forensic timeline is a refusal, not a failure: the #1676 skip shape, the job
      // ENDS (finished, never failed) and the pill goes idle, never red. Checked only once the job
      // holds the case slot, so an import queued ahead still lands its events before the check.
      if ((await options.stateStore?.load(caseId))?.forensicTimeline.length === 0) {
        if (job) await options.jobManager?.finish(job.jobId);
        options.onAiStatus?.(caseId, { status: "idle", at: new Date().toISOString() });
        markAiBudgetUnspent(res); // nothing reached a model: the AI-budget slot goes back (#1825)
        return res.status(200).json({ skipped: EMPTY_TIMELINE, message: NOTHING_TO_REVIEW });
      }
      options.onAiStatus?.(caseId, {
        status: "analyzing",
        phase: "synthesizing",
        at: new Date().toISOString(),
        detail: `running ${label}`,
      });
      const record = await options.pipeline!.secondOpinion(caseId, {
        deepReasoning,
        signal: closeStop.signal,
        stillOpen,
      });
      // Finished BEFORE the idle push: the dashboard re-derives the pill from jobs on that push.
      if (job) await options.jobManager?.finish(job.jobId);
      options.onAiStatus?.(caseId, { status: "idle", at: new Date().toISOString() });
      options.onSecondOpinion?.(caseId);
      void logActivity(options.activityLogStore, options.onActivity, caseId, {
        category: "ai",
        action: "second-opinion",
        detail: `second opinion ran — ${freshDeltas(record).length} delta(s)${deepReasoning ? " (deep reasoning)" : ""}`,
      });
      return res.status(200).json(await marked(caseId, record));
    } catch (err) {
      if (err instanceof CaseClosedDuringRunError || closeStop.signal.aborted)
        return await closedDuringRun(res, caseId, job?.jobId);
      // secondOpinion() calls synthesize() twice (secondOpinionRun.ts), so it inherits the merge
      // gate — and a gate is a question, not a failed second opinion. The job still has to END:
      // hold() ends it with the same encoding the synthesis routes use (#1801) — cancel() would
      // refuse a non-cancellable job and leave the case's slot held. The pill
      // reads "on hold" regardless, since a pending hold outranks the last job's failure.
      const held = isAnalystDecisionGate(err);
      if (job && held) await options.jobManager?.hold(job.jobId, (err as Error).message);
      else if (job) {
        await options.jobManager?.fail(job.jobId, err, { code: "second_opinion_failed", retryable: false });
      }
      options.onAiStatus?.(caseId, {
        status: held ? "blocked" : "error",
        at: new Date().toISOString(),
        detail: (err as Error).message,
      });
      return sendPipelineError(res, err);
    } finally {
      closeStop.end();
    }
  }

  // #3776: the case was closed while the run worked. Nothing was saved; the job ends, the pill goes
  // idle, no activity is logged, and the analyst is told the result was discarded.
  async function closedDuringRun(res: Response, caseId: string, jobId: string | undefined) {
    const closed = new CaseClosedDuringRunError(SECOND_OPINION);
    if (jobId)
      await options.jobManager?.fail(jobId, closed, { code: CASE_CLOSED_DURING_RUN, retryable: false });
    options.onAiStatus?.(caseId, { status: "idle", at: new Date().toISOString() });
    return res.status(409).json({ error: closed.message });
  }

  // Fetch the last second-opinion record for a case (or null). Read-only; no AI.
  app.get("/cases/:id/second-opinion", async (req: Request, res: Response) => {
    if (!options.secondOpinionStore) return res.status(200).json(null);
    try {
      const record = await options.secondOpinionStore.load(req.params.id);
      // #3267 — a case-open panel read: only the findings are needed, so the overview load (no
      // forensic rows) keeps it out of the heavy-read gate.
      const findings = record ? (await options.stateStore?.loadOverview(req.params.id))?.findings : undefined;
      return res.status(200).json(await marked(req.params.id, record, findings));
    } catch (err) {
      return sendPipelineError(res, err);
    }
  });

  // Accept or reject ONE second-opinion delta. Accept (re-)applies all accepted deltas onto the
  // case (idempotent; durable across re-synthesis); reject only records the decision. The case
  // state is otherwise untouched. Body: { deltaId, accept }.
  app.post("/cases/:id/second-opinion/apply", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.secondOpinionStore)
      return res.status(501).json({ error: "second opinion not configured" });
    const deltaId = typeof req.body?.deltaId === "string" ? req.body.deltaId.trim() : "";
    const accept = req.body?.accept === true;
    if (!deltaId) return res.status(400).json({ error: "deltaId is required" });
    try {
      const { record, state } = await options.pipeline.applySecondOpinion(req.params.id, deltaId, accept);
      options.onSecondOpinion?.(req.params.id);
      void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "ai",
        action: "second-opinion-apply",
        detail: `delta ${deltaId} — ${accept ? "accepted" : "rejected"}`,
      });
      return res.status(200).json(await marked(req.params.id, record, state.findings));
    } catch (err) {
      if (err instanceof PresidioApprovalRequired)
        return sendPipelineError(res, err, { caseId: req.params.id, onAiStatus: options.onAiStatus });
      const msg = (err as Error).message;
      const code = /unknown second-opinion delta/.test(msg) ? 404 : /no second opinion/.test(msg) ? 409 : 500;
      return res.status(code).json({ error: msg });
    }
  });

  // Keep or Drop ONE accepted decision the primary model has reopened (#1972). Keep: the decision
  // stands and the primary's new call becomes the call it overrules. Drop: the decision is rejected
  // and its finding goes back to the primary's call. 409 when the decision is not reopened.
  // Body: { deltaId, keep }.
  app.post("/cases/:id/second-opinion/reopened", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.secondOpinionStore)
      return res.status(501).json({ error: "second opinion not configured" });
    const deltaId = typeof req.body?.deltaId === "string" ? req.body.deltaId.trim() : "";
    const keep = req.body?.keep === true;
    if (!deltaId) return res.status(400).json({ error: "deltaId is required" });
    try {
      const { record, state } = await options.pipeline.resolveReopenedSecondOpinion(
        req.params.id,
        deltaId,
        keep,
      );
      options.onSecondOpinion?.(req.params.id);
      void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "ai",
        action: "second-opinion-reopened",
        detail: `reopened delta ${deltaId} — ${keep ? "kept" : "dropped, primary call restored"}`,
      });
      return res.status(200).json(await marked(req.params.id, record, state.findings));
    } catch (err) {
      const msg = (err as Error).message;
      const code = /unknown second-opinion delta/.test(msg)
        ? 404
        : /not reopened|no second opinion/.test(msg)
          ? 409
          : 500;
      return res.status(code).json({ error: msg });
    }
  });

  // Bulk accept-all / reject-all over the still-pending second-opinion deltas, in one pass. Body:
  // { accept } or { followReferee: true } (accept_b → accept, keep_a → reject, no call → pending).
  app.post("/cases/:id/second-opinion/apply-all", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.secondOpinionStore)
      return res.status(501).json({ error: "second opinion not configured" });
    const accept = req.body?.followReferee === true ? "referee" : req.body?.accept === true;
    try {
      const { record, state } = await options.pipeline.applyAllSecondOpinion(req.params.id, accept);
      options.onSecondOpinion?.(req.params.id);
      void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "ai",
        action: "second-opinion-apply-all",
        detail: `all pending deltas — ${accept === "referee" ? "per the referee" : accept ? "accepted" : "rejected"}`,
      });
      return res.status(200).json(await marked(req.params.id, record, state.findings));
    } catch (err) {
      if (err instanceof PresidioApprovalRequired)
        return sendPipelineError(res, err, { caseId: req.params.id, onAiStatus: options.onAiStatus });
      const msg = (err as Error).message;
      const code = /no second opinion/.test(msg) ? 409 : 500;
      return res.status(code).json({ error: msg });
    }
  });

  // Re-run ONLY the referee over a saved second opinion whose referee failed (#1587). No synthesis
  // runs; the saved prompt is replayed. 200 + record on success; 502 + { error, record } when the
  // referee fails again (the record carries the fresh failure for the panel); 409 when there is
  // nothing to re-run or a newer second opinion replaced this one; a gate answers as a gate.
  app.post("/cases/:id/second-opinion/referee", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.secondOpinionStore)
      return res.status(501).json({ error: "second opinion not configured" });
    const caseId = req.params.id;
    try {
      const { record, failed } = await options.pipeline.rerunSecondOpinionReferee(caseId, {
        stillOpen: () => assertStillOpen(ctx.store, caseId, "second-opinion referee"),
      });
      options.onSecondOpinion?.(caseId);
      void logActivity(options.activityLogStore, options.onActivity, caseId, {
        category: "ai",
        action: "second-opinion-referee",
        detail: failed
          ? `referee re-run failed — ${record.refereeError?.message ?? "unknown error"}`
          : `referee re-run — ${record.referee}`,
      });
      if (failed)
        return res.status(502).json({
          error: record.refereeError?.message ?? "referee failed",
          record: await marked(caseId, record),
        });
      return res.status(200).json(await marked(caseId, record));
    } catch (err) {
      if (err instanceof CaseClosedDuringRunError) return res.status(409).json({ error: err.message });
      if (isAnalystDecisionGate(err))
        return sendPipelineError(res, err, { caseId, onAiStatus: options.onAiStatus });
      const msg = (err as Error).message;
      const code = /no second opinion|did not fail|newer second opinion|no referee|already running/.test(msg)
        ? 409
        : 500;
      return res.status(code).json({ error: msg });
    }
  });
}
