import type { Express, Request, Response } from "express";
import { clientGone, requestAbortSignal } from "../http/requestAbort.js";
import { logActivity } from "../analysis/activityLog.js";
import { describeFindingTagDiffs, diffFindingTags } from "../analysis/findingTagDiff.js";
import { parseMinSeverity } from "../analysis/severityFloor.js";
import { registerSecondOpinionRoutes } from "./secondOpinionRoutes.js";
import { registerAnalystEditRoutes } from "./analystEdits.js";
import { readPublicAsset } from "../serverAssets.js";
import { withNonce } from "../http/securityHeaders.js";
import { markAiBudgetUnspent } from "../http/rateLimiter.js";
import {
  defaultReportTemplate,
  isReportSectionEnabled,
  type ReportSectionKey,
} from "../reports/reportTemplate.js";
import {
  HYPOTHESIS_STATUSES,
  type HypothesisStatus,
  type HypothesisPatch,
  type NewHypothesis,
} from "../analysis/hypothesis.js";
import type { InvestigationQuestion, QuestionStatus } from "../analysis/stateTypes.js";
import { sendPipelineError } from "./presidioApproval.js";
import { bodyTextList } from "./bodyTextList.js";
import { CaseClosedDuringRunError, assertStillOpen, openAtPress } from "./caseCloseJobs.js";
import { sendSynthesisRouteFailure } from "./analystGate.js";
import {
  loadEventTagLabelMap,
  loadStarredEventIds,
  parseTechniqueHuntBody,
  parseViewSummaryFilters,
} from "./aiActionArgs.js";
import { recordAnalystInput } from "./analystInput.js";
import type { RouteContext } from "./context.js";
import { CaseFrozenWhileWaitingError, runUnfrozenExclusive } from "./importCaseGuard.js";
import { renderStandalonePresentationChecked } from "../reports/presentationExport.js";
import { logEvidenceSafety } from "./evidenceSafetyLog.js";
import { flagHuntArtifacts } from "./huntArtifactFlags.js";
import {
  PRE_SYNTH_BACKUP_DETAIL,
  preSynthesisBackup,
  preSynthesisBackupEnabled,
} from "./preSynthesisBackup.js";

/** #3961: the Generate reply and activity line when the model returned no narrative text. */
const NARRATIVE_NOTHING_GENERATED = "the model returned no narrative — the saved narrative is unchanged";

/**
 * AI synthesis / Q&A / summary domain: the large cluster of LLM-backed (and LLM-adjacent) endpoints
 * that read the synthesized case and either derive fresh conclusions, answer questions, or project
 * the case for consumers. Pure structural move out of createApp (see routes/system.ts for the
 * conventions) — no handler logic changed. Groups:
 *   - ai-control (GET/POST) — per-case AI on/off + notebook toggle; POST turning it on kicks a
 *     background backfill of everything captured while off.
 *   - synthesize            — on-demand holistic synthesis (findings / MITRE / attacker path).
 *   - synth-meta / ai-cost  — read-only last-synthesis metadata + per-case token/cost totals.
 *   - second-opinion (POST run / GET last / apply / apply-all) — a second model's independent
 *     re-synthesis, stored as non-destructive deltas applied per-item.
 *   - events/:eid/explain   — explain one forensic event in context (ephemeral).
 *   - questions             — pin an analyst key question so synthesis preserves + answers it.
 *   - hypotheses (CRUD)     — status-tracked investigative hypotheses.
 *   - narrative (POST generate / PUT save-edit) — prose narrative timeline.
 *   - executive-summary / remediation-plan — one-shot management/defensive AI generations.
 *   - adversary-hints (GET) + adversary-hints/hunt-technique (POST) — offline ATT&CK-group hints +
 *     an AI VQL-hunt suggestion for a likely-next technique.
 *   - memory/next-steps     — the memory-forensics "next Volatility command" agent; left here by the
 *     velociraptor domain (it's an AI generator, not Velociraptor plumbing).
 *   - mobile-summary        — the phone PWA's read-only case projection.
 *   - presentation / present/export / present — the slide-deck JSON, its standalone-HTML export, and
 *     the static viewer page.
 *
 * Shared surface — reuses already-graduated ctx members; nothing new was invented beyond the two
 * graduated below:
 *   - store, options — stable ctx surface. (Text-AI gates ask the pipeline directly via
 *     options.pipeline.hasSynthesisProvider(), NOT ctx.hasAiProvider — that reflects only the
 *     screenshot/vision provider and would 501 every text feature in an OCR-less install.)
 *   - getControl — an already-graduated stable method, reused as-is. The post-synthesis playbook
 *     refresh is the pipeline's after-synthesis hook (#3494), shared by every synthesis path.
 *   - captureBuffers() — the live accessor for the per-case capture buffer Map; the ai-control POST
 *     handler drops the pending buffer through it when pausing (the ONE non-verbatim rebind: the
 *     original `buffers.set(...)` became `ctx.captureBuffers().set(...)`).
 *   - setControl / backfill — GRADUATED for this domain (see context.ts). setControl is the AI-control
 *     write path (also used by createApp's flush/backfill, so graduated not moved); backfill is the
 *     AI off→on catch-up, used only here but kept in createApp because it's wired to the PRIVATE
 *     synth machinery (scheduleSynthesis + its synthTimers debounce map) that no route reaches.
 *
 * Domain-local state handling (the main correctness risk, recorded explicitly):
 *   - controlCache (the AI-control Map) — NOT moved, NOT graduated. It backs getControl/setControl,
 *     BOTH of which stay in createApp; no moved route touches the cache directly, so it stays fully
 *     private to createApp.
 *   - synthTimers (the debounce timers Map) — NOT moved, NOT graduated. It's private to
 *     scheduleSynthesis, which stays in createApp (fired by flush + the capture-backfill paths); no
 *     moved route touches it. synthInFlight (a ctx live accessor) is likewise untouched here.
 *
 * Module-local, moved verbatim:
 *   - reportSectionEnabled — gates the per-section AI generators (executive-summary, narrative) so a
 *     section disabled in the report template never spends tokens (#168). Depended only on options +
 *     report-template helpers and was used ONLY by these two moved routes, so it moved in wholesale
 *     rather than graduating (a future reportsExport domain can graduate it on demand if it needs it).
 *   - asStringArray — the small hypotheses request coercion helper.
 *   - logLine / errLine — module-private wrappers mirroring createApp's (serverLogger.info/error), so
 *     the moved handler bodies keep their original log calls verbatim.
 */
export function registerAiSynthesisRoutes(app: Express, ctx: RouteContext): void {
  const { options, getControl, setControl, backfill } = ctx;

  // Module-private wrappers mirroring createApp's logLine/errLine (serverLogger.info/error), so the
  // moved handler bodies keep their original `logLine(...)` / `errLine(...)` calls verbatim.
  const logLine = (msg: string): void => ctx.serverLogger.info(msg);
  const errLine = (msg: string): void => ctx.serverLogger.error(msg);

  // Resolve the report template selected for a case (mirrors ReportWriter.loadTemplate) and report
  // whether a given canonical section is enabled — used to gate the per-section AI generators so a
  // section the analyst disabled in their report template never spends tokens on content that
  // won't be rendered (issue #168). Conservative: only returns false when we positively know the
  // section is off; an unwired store, a dangling id, or any error never blocks generation.
  const reportSectionEnabled = async (caseId: string, key: ReportSectionKey): Promise<boolean> => {
    if (!options.reportTemplateStore || !options.reportTemplateControlStore) return true;
    try {
      const { templateId } = await options.reportTemplateControlStore.load(caseId);
      const tpl = (await options.reportTemplateStore.get(templateId)) ?? defaultReportTemplate();
      return isReportSectionEnabled(tpl, key);
    } catch {
      return true;
    }
  };

  // AI analysis on/off per case. GET reads it; POST { enabled } sets it. Turning it
  // ON triggers a background backfill of everything captured while it was off.
  app.get("/cases/:id/ai-control", async (req: Request, res: Response) => {
    try {
      return res.status(200).json(await getControl(req.params.id));
    } catch (err) {
      return sendPipelineError(res, err);
    }
  });

  app.post("/cases/:id/ai-control", async (req: Request, res: Response) => {
    try {
      const body = req.body ?? {};
      // Strict: Boolean(undefined) paused AI and dropped the capture buffer on a body that forgot the field.
      if (typeof body.enabled !== "boolean")
        return res.status(400).json({ error: "enabled must be true or false" });
      const enabled: boolean = body.enabled;
      const patch: Parameters<typeof setControl>[1] = { enabled };
      // Optional: toggle whether the analyst notebook is sent to the synthesis prompt.
      if (typeof body.includeNotebook === "boolean") patch.includeNotebook = body.includeNotebook;
      const prev = await getControl(req.params.id);
      const next = await setControl(req.params.id, patch);
      if (!enabled) {
        ctx.captureBuffers().set(req.params.id, []); // drop pending buffer when pausing
        options.onAiStatus?.(req.params.id, {
          status: "idle",
          at: new Date().toISOString(),
          detail: "AI paused",
        });
      } else if (!prev.enabled) {
        void backfill(req.params.id); // resumed → analyze the gap
      }
      return res.status(200).json(next);
    } catch (err) {
      return sendPipelineError(res, err);
    }
  });

  // On-demand holistic synthesis: derive findings / MITRE / attacker path from the
  // forensic timeline. (Per-window capture builds the timeline; this writes the
  // conclusions.) Broadcasts the updated state to dashboard clients via onState.
  app.post("/cases/:id/synthesize", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.pipeline.hasSynthesisProvider())
      return res.status(501).json({ error: "AI provider not configured for synthesis" });
    const caseId = req.params.id;
    // #2437: a closed or archived case is refused by the central gate (composition/caseWriteGuard.ts).
    // Per-run Chain-of-Thought toggle (#121): "deepReasoning" enables extended thinking for THIS run
    // only (no .env edit + restart) — an optional thinkingTokens overrides the budget. Off otherwise.
    const deepReasoning = (req.body as { deepReasoning?: unknown })?.deepReasoning === true;
    const reqThinking = Number((req.body as { thinkingTokens?: unknown })?.thinkingTokens);
    const thinkingTokens =
      Number.isFinite(reqThinking) && reqThinking > 0 ? Math.floor(reqThinking) : undefined;
    const synthDetail = deepReasoning ? "synthesizing (deep reasoning)" : "synthesizing conclusions";
    // Decided once per run, so the status line and the backup itself cannot disagree.
    const backsUp = Boolean(options.backupManager) && preSynthesisBackupEnabled();
    options.onAiStatus?.(caseId, {
      status: "analyzing",
      ...(backsUp ? { phase: "backing-up" as const, detail: PRE_SYNTH_BACKUP_DETAIL } : {}),
      ...(backsUp ? {} : { phase: "synthesizing" as const, detail: synthDetail }),
      at: new Date().toISOString(),
    });
    // #225: track this manual synthesis as a cancellable job so the analyst can abort a long run.
    // exclusive: a second re-synthesize for the same case (double-click, or racing the "Generate
    // hypotheses" button / a live auto-synthesis) supersedes rather than running alongside it.
    const job = options.jobManager?.register({
      caseId,
      kind: "synthesis",
      label: "synthesis",
      cancellable: true,
      exclusive: true,
    });
    try {
      // Inside the try: cancelling a still-QUEUED job rejects its admission, so this throws — and
      // the catch below reports that as 499 "cancelled" rather than a 500. See jobManager's deferred().
      await job?.ready;
      // #4168, #4189: a dead Presidio analyzer or a waiting duplicate-host decision stops the run here,
      // before the backup and the case load.
      await options.pipeline.runPreflight(caseId, job?.signal);
      // Pre-synthesis backup (#180): snapshot state before overwriting conclusions. Best-effort, but
      // never silent (#3696): a run without a rollback point is told to the analyst.
      const backupWarning = backsUp ? await preSynthesisBackup(ctx, caseId) : undefined;
      if (backsUp) {
        options.onAiStatus?.(caseId, {
          status: "analyzing",
          phase: "synthesizing",
          at: new Date().toISOString(),
          detail: backupWarning ? `${synthDetail} — no backup (${backupWarning})` : synthDetail,
        });
      }
      // What the kept findings were tagged with before this run, for the tag-change lines (#1684).
      const before = await options.stateStore?.load(caseId).catch(() => undefined);
      // Explicit user action → force, so it always runs even if inputs are unchanged.
      let skipped: string | undefined;
      const state = await options.pipeline.synthesize(caseId, {
        force: true,
        onSkip: (reason) => {
          skipped = reason;
        },
        deepReasoning,
        ...(thinkingTokens !== undefined ? { thinkingTokens } : {}),
        ...(job?.signal ? { signal: job.signal } : {}),
      });
      if (job) await options.jobManager?.finish(job.jobId);
      // The playbook follows the fresh next steps/findings through the pipeline's after-synthesis
      // hook (#3494), which every synthesis path shares — not here, or it would rebuild twice.
      options.onAiStatus?.(caseId, { status: "idle", at: new Date().toISOString() });
      // #1676: an empty forensic timeline stops synthesize() before any model call. Say so — never
      // "synthesis ran", which told the analyst a run happened when none did.
      const skipMessage = skipped ? "nothing to synthesize — the forensic timeline is empty" : undefined;
      if (skipped) markAiBudgetUnspent(res); // no model call, so no AI-budget slot spent (#1825)
      // Best-effort and in order: one line per kept finding whose ATT&CK tags moved (#1684), then
      // the run summary.
      const log = (action: string, detail: string) =>
        logActivity(options.activityLogStore, options.onActivity, caseId, { category: "ai", action, detail });
      const tagLines = before
        ? describeFindingTagDiffs(diffFindingTags(before.findings, state.findings))
        : [];
      void tagLines
        .reduce((p, line) => p.then(() => log("synthesis-tag-change", line)), Promise.resolve())
        .then(() =>
          log(
            "synthesis",
            skipMessage ??
              `synthesis ran — ${state.findings.length} finding(s), ${state.mitreTechniques.length} technique(s)${deepReasoning ? " (deep reasoning)" : ""}`,
          ),
        );
      return res.status(200).json({
        ...(skipped ? { skipped, message: skipMessage } : {}),
        ...(backupWarning ? { backupWarning } : {}),
        findings: state.findings.length,
        mitreTechniques: state.mitreTechniques.length,
        forensicEvents: state.forensicTimeline.length,
        attackerPath: Boolean(state.attackerPath),
        narrativeTimeline: Boolean(state.narrativeTimeline),
      });
    } catch (err) {
      // Gate → 409 + "blocked"; superseded → 499; anything else → the error path. See analystGate.ts.
      return sendSynthesisRouteFailure(res, err, {
        caseId,
        options,
        ...(job ? { job } : {}),
        activityAction: "synthesis",
      });
    }
  });

  // The second-opinion routes live in routes/secondOpinionRoutes.ts (#1587); registered HERE so
  // their stack position is the one they always had.
  registerSecondOpinionRoutes(app, ctx);

  // Explain a single forensic event in context (issue #141). EPHEMERAL — no state change.
  // Returns structured analysis: what happened, why it matters, ATT&CK mapping, pivot queries,
  // and evidence for/against maliciousness. Useful for junior analysts and training.
  app.post("/cases/:id/events/:eid/explain", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.pipeline.hasSynthesisProvider())
      return res.status(501).json({ error: "AI provider not configured for event explanation" });
    try {
      const result = await options.pipeline.explainEvent(req.params.id, req.params.eid);
      return res.status(200).json(result);
    } catch (err: unknown) {
      const msg = (err as Error).message;
      if (msg.startsWith("event not found") || msg.startsWith("Case not found"))
        return res.status(404).json({ error: msg });
      errLine(`[explain] case=${req.params.id} event=${req.params.eid}: ${msg}`);
      return sendPipelineError(res, err, { caseId: req.params.id, onAiStatus: options.onAiStatus });
    }
  });

  // Generate a management-facing executive summary over the synthesized case (one text-only AI
  // call). The dashboard shows it and can save it into report-meta.executiveSummary, which then
  // overrides the auto-derived summary in the generated report.
  app.post("/cases/:id/executive-summary", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.pipeline.hasSynthesisProvider())
      return res.status(501).json({ error: "AI provider not configured for executive summary" });
    if (!(await reportSectionEnabled(req.params.id, "executiveSummary")))
      return res.status(409).json({
        error:
          "The Executive summary section is disabled in this case's report template — enable it in Settings → Report template to generate (skipped to save tokens).",
        sectionDisabled: true,
        section: "executiveSummary",
      });
    try {
      // #3956/#3959: closed while the model ran — no activity line in the closed case, as for #3837.
      const stillOpen = await openAtPress(ctx.store, req.params.id, "executive summary");
      const result = await options.pipeline.executiveSummary(req.params.id);
      await stillOpen();
      void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "ai",
        action: "executive-summary",
        detail: "executive summary generated",
      });
      return res.status(200).json(result);
    } catch (err) {
      if (err instanceof CaseClosedDuringRunError) return res.status(409).json({ error: err.message });
      return sendPipelineError(res, err, { caseId: req.params.id, onAiStatus: options.onAiStatus });
    }
  });

  // TimeSketch-style Starred Events Report: ONE text-only AI call over ONLY the analyst-starred
  // events (stars = the reserved "starred" analyst tag). Button-triggered, EPHEMERAL — review,
  // copy, or persist via the PUT below. 400 when nothing is starred (the dashboard guards too).
  app.post("/cases/:id/starred-report", async (req: Request, res: Response) => {
    // Gate on the SYNTHESIS (text) provider, not hasAiProvider() (the VISION/OCR provider): this is a
    // text-only call driven by synthesisProvider, so it must work whenever DFIR_AI_SYNTH_PROVIDER (or
    // the DFIR_AI_PROVIDER it falls back to) is set — even if the vision provider alone is unconfigured.
    if (!options.pipeline || !options.pipeline.hasSynthesisProvider())
      return res.status(501).json({ error: "AI provider not configured for starred report" });
    if (!options.tagsStore) return res.status(501).json({ error: "tags not configured" });
    try {
      const starredIds = await loadStarredEventIds(options, req.params.id);
      if (!starredIds.length)
        return res.status(400).json({ error: "no starred events — star rows (☆) in the timeline first" });
      // #3959: the promotion lands before the model call, while the case is open (CLAUDE.md §7).
      const stillOpen = await openAtPress(ctx.store, req.params.id, "starred events report");
      const result = await options.pipeline.starredReport(req.params.id, starredIds);
      await stillOpen();
      void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "ai",
        action: "starred-report",
        detail: `starred events report generated (${result.usedEvents}/${result.eventCount} starred events)`,
      });
      return res.status(200).json(result);
    } catch (err) {
      if (err instanceof CaseClosedDuringRunError) return res.status(409).json({ error: err.message });
      const msg = (err as Error).message;
      if (msg === "no starred events") return res.status(400).json({ error: msg });
      errLine(`[starred-report] case=${req.params.id}: ${msg}`);
      return sendPipelineError(res, err, { caseId: req.params.id, onAiStatus: options.onAiStatus });
    }
  });

  // The saved copy of the starred report (a per-case side file; survives reload, overwritten on
  // each save). GET → 200 null when nothing is saved yet: an ordinary state on every case load, not
  // a failed request for the browser console (#2462).
  app.get("/cases/:id/starred-report", async (req: Request, res: Response) => {
    if (!options.starredReportStore)
      return res.status(501).json({ error: "starred report store not configured" });
    try {
      const saved = await options.starredReportStore.load(req.params.id);
      if (!saved) return res.status(200).json(null);
      return res.status(200).json(saved);
    } catch (err) {
      return sendPipelineError(res, err);
    }
  });

  app.put("/cases/:id/starred-report", async (req: Request, res: Response) => {
    if (!options.starredReportStore)
      return res.status(501).json({ error: "starred report store not configured" });
    const markdown = typeof req.body?.markdown === "string" ? req.body.markdown : "";
    if (!markdown.trim()) return res.status(400).json({ error: "markdown is required" });
    try {
      const saved = {
        markdown,
        savedAt: new Date().toISOString(),
        eventCount: Number(req.body?.eventCount) || 0,
      };
      await options.starredReportStore.save(req.params.id, saved);
      void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "ai",
        action: "starred-report-saved",
        detail: "starred events report saved to case",
      });
      return res.status(200).json(saved);
    } catch (err) {
      return sendPipelineError(res, err);
    }
  });

  // Summarize the analyst's CURRENT super-timeline view (TimeSketch's "seen events" summary):
  // the body carries the dashboard's active filter set (same names/values as the GET
  // /super-timeline query params). Button-triggered, EPHEMERAL — nothing is stored.
  app.post("/cases/:id/view-summary", async (req: Request, res: Response) => {
    // Synthesis (text) provider gate — see the starred-report route above for why this is
    // hasSynthesisProvider() rather than the vision-provider hasAiProvider().
    if (!options.pipeline || !options.pipeline.hasSynthesisProvider())
      return res.status(501).json({ error: "AI provider not configured for view summary" });
    if (!options.superTimelineStore) return res.status(501).json({ error: "super-timeline not configured" });
    const filters = parseViewSummaryFilters(req.body);
    try {
      // Tag label map — same construction as the GET /super-timeline route, so labels=/starred
      // filter by the case's analyst tags here too.
      const tagLabelMap = await loadEventTagLabelMap(options, req.params.id);
      const stillOpen = await openAtPress(ctx.store, req.params.id, "view summary"); // #3959
      const result = await options.pipeline.viewSummary(req.params.id, filters, tagLabelMap);
      await stillOpen();
      void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "ai",
        action: "view-summary",
        detail: `view summary generated (${result.usedEvents}/${result.eventCount} matching events)`,
      });
      return res.status(200).json(result);
    } catch (err) {
      if (err instanceof CaseClosedDuringRunError) return res.status(409).json({ error: err.message });
      const msg = (err as Error).message;
      if (msg === "no events match the current filters") return res.status(400).json({ error: msg });
      errLine(`[view-summary] case=${req.params.id}: ${msg}`);
      return sendPipelineError(res, err, { caseId: req.params.id, onAiStatus: options.onAiStatus });
    }
  });

  // Generate an incident-specific remediation plan (#178) — one text-only AI call, grounded in the
  // case's findings + the deterministic ATT&CK mitigations. Ephemeral (no state change); the
  // dashboard renders it under the Mitigation & Defensive Countermeasures panel.
  app.post("/cases/:id/remediation-plan", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.pipeline.hasSynthesisProvider())
      return res.status(501).json({ error: "AI provider not configured for remediation plan" });
    try {
      const stillOpen = await openAtPress(ctx.store, req.params.id, "remediation plan"); // #3959
      const result = await options.pipeline.remediationPlan(req.params.id);
      await stillOpen();
      void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "ai",
        action: "remediation-plan",
        detail: "remediation plan generated",
      });
      return res.status(200).json(result);
    } catch (err) {
      if (err instanceof CaseClosedDuringRunError) return res.status(409).json({ error: err.message });
      return sendPipelineError(res, err, { caseId: req.params.id, onAiStatus: options.onAiStatus });
    }
  });

  // On-demand hypothesis falsification review (issue #71) — one text-only AI call that weighs each OPEN
  // hypothesis's supporting vs. refuting evidence and returns an ADVISORY recommended status. Ephemeral:
  // it NEVER mutates a hypothesis (the analyst applies any recommendation via the existing PATCH route).
  app.post("/cases/:id/hypothesis-review", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.pipeline.hasSynthesisProvider())
      return res.status(501).json({ error: "AI provider not configured for hypothesis review" });
    if (!options.hypothesisStore) return res.status(501).json({ error: "hypotheses not configured" });
    try {
      const stillOpen = await openAtPress(ctx.store, req.params.id, "hypothesis review"); // #3959
      const result = await options.pipeline.hypothesisReview(req.params.id);
      await stillOpen();
      void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "ai",
        action: "hypothesis-review",
        detail: `reviewed ${result.reviews.length} open hypothes${result.reviews.length === 1 ? "is" : "es"}`,
      });
      return res.status(200).json(result);
    } catch (err) {
      if (err instanceof CaseClosedDuringRunError) return res.status(409).json({ error: err.message });
      return sendPipelineError(res, err, { caseId: req.params.id, onAiStatus: options.onAiStatus });
    }
  });

  // Generate (or regenerate) a prose narrative timeline for the case (one text-only AI call).
  // Saves the result to state.narrativeTimeline so it persists and appears in the report/dashboard.
  app.post("/cases/:id/narrative", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.pipeline.hasSynthesisProvider())
      return res.status(501).json({ error: "AI provider not configured for narrative generation" });
    // The narrative timeline renders under report section 3.2, inside the "Timeline of events"
    // major section — so a disabled `timeline` section means the narrative won't appear; skip its
    // AI call to save tokens (issue #168). The analyst's already-saved narrative is left intact.
    if (!(await reportSectionEnabled(req.params.id, "timeline")))
      return res.status(409).json({
        error:
          "The Timeline section (which contains the narrative) is disabled in this case's report template — enable it in Settings → Report template to generate (skipped to save tokens).",
        sectionDisabled: true,
        section: "timeline",
      });
    try {
      const result = await options.pipeline.generateNarrative(req.params.id, {
        stillOpen: () => assertStillOpen(ctx.store, req.params.id, "narrative generation"),
      });
      // #3961: a reply with no narrative text saved nothing. Say so, as the synthesis skip does —
      // never "generated". The model call was made, so its cost line stands.
      const message = result.nothingGenerated ? NARRATIVE_NOTHING_GENERATED : undefined;
      void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "ai",
        action: "narrative",
        detail: message ?? "narrative timeline generated",
      });
      return res.status(200).json(message ? { ...result, message } : result);
    } catch (err) {
      // #3837: closed while the model ran — nothing saved, no activity line.
      if (err instanceof CaseClosedDuringRunError) return res.status(409).json({ error: err.message });
      return sendPipelineError(res, err, { caseId: req.params.id, onAiStatus: options.onAiStatus });
    }
  });

  // Analyst edits to the narrative, the Attack Path and key-question answers (#3215), kept by
  // synthesis. Registered here, where PUT /narrative always sat, so the express stack keeps its order.
  registerAnalystEditRoutes(app, ctx);

  // Last-synthesis metadata: when synthesis last actually ran + what changed in the findings.
  // Backs the dashboard's "last synthesized N ago" indicator and the what-changed diff view.
  app.get("/cases/:id/synth-meta", async (req: Request, res: Response) => {
    if (!options.synthMetaStore) return res.status(501).json({ error: "synth metadata not configured" });
    try {
      return res.status(200).json(await options.synthMetaStore.load(req.params.id));
    } catch (err) {
      return sendPipelineError(res, err);
    }
  });

  // Per-case AI cost/token totals (Settings → Diagnostics "AI cost — this case" card).
  app.get("/cases/:id/ai-cost", async (req: Request, res: Response) => {
    if (!options.aiCostStore) return res.status(501).json({ error: "AI cost tracking not configured" });
    try {
      return res.status(200).json(await options.aiCostStore.load(req.params.id));
    } catch (err) {
      return sendPipelineError(res, err);
    }
  });

  // Add an analyst question to the case's open key questions (any client; Watson's own
  // "Add to open questions" goes through its proposals instead).
  // It's pinned, so synthesis preserves it and answers it once the evidence supports it.
  // Serialized on the per-case StateLock (same as PUT /narrative) so a concurrent synthesis's
  // persistLatest can't overwrite the analyst's just-added question.
  app.post("/cases/:id/questions", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    const question = typeof req.body?.question === "string" ? req.body.question.trim() : "";
    if (!question) return res.status(400).json({ error: "question is required" });
    const statusIn = String(req.body?.status ?? "unknown");
    const status: QuestionStatus = statusIn === "answered" || statusIn === "partial" ? statusIn : "unknown";
    try {
      const stateStore = options.stateStore;
      const result = await runUnfrozenExclusive(ctx, req.params.id, async () => {
        const state = await stateStore.load(req.params.id);
        const nums = state.keyQuestions
          .map((q) => Number(/^aq(\d+)$/.exec(q.id)?.[1]))
          .filter((n) => !Number.isNaN(n));
        const newQuestion: InvestigationQuestion = {
          id: `aq${(nums.length ? Math.max(...nums) : 0) + 1}`,
          question,
          status,
          answer: typeof req.body?.answer === "string" ? req.body.answer : "",
          pointer: typeof req.body?.pointer === "string" ? req.body.pointer : "",
          pinned: true,
        };
        const next = { ...state, keyQuestions: [...state.keyQuestions, newQuestion] };
        await stateStore.save(next);
        return { newQuestion, next };
      });
      options.onState?.(result.next);
      await recordAnalystInput(ctx, req.params.id, "triage", "question-added", "question added");
      return res.status(201).json(result.newQuestion);
    } catch (err) {
      if (err instanceof CaseFrozenWhileWaitingError) return res.status(423).json({ error: err.message });
      return sendPipelineError(res, err);
    }
  });

  // Hypotheses (issue #140) — status-tracked investigative hypotheses (analyst-authored or
  // auto-generated by synthesis). CRUD over the per-case HypothesisStore; each write pings live
  // dashboard clients. A PATCH marks the hypothesis analystTouched, freezing it from synthesis refresh.
  // The GET (with the evidence assessment) and the exclusions live in routes/hypothesisEvidence.ts.
  // #3907: a list is optional (a non-list is ignored, as before), but a non-text entry is refused.
  const HYPOTHESIS_LISTS = [
    "relatedTechniques",
    "relatedEventIds",
    "relatedIocIds",
    "alternativeIds",
  ] as const;
  const hypothesisLists = (body: Record<string, unknown> | undefined) => {
    const lists: Partial<Record<(typeof HYPOTHESIS_LISTS)[number], string[]>> = {};
    for (const field of HYPOTHESIS_LISTS) {
      if (!Array.isArray(body?.[field])) continue;
      const parsed = bodyTextList(body[field], field);
      if ("problem" in parsed) return { problem: parsed.problem };
      lists[field] = parsed.list;
    }
    return { lists };
  };
  // A present-but-unknown status is an error, not a silent default (an absent one stays optional).
  const badStatus = (v: unknown) => v != null && !HYPOTHESIS_STATUSES.includes(v as HypothesisStatus);
  const badStatusError = { error: `status must be one of: ${HYPOTHESIS_STATUSES.join(", ")}` };

  app.post("/cases/:id/hypotheses", async (req: Request, res: Response) => {
    if (!options.hypothesisStore) return res.status(501).json({ error: "hypotheses not configured" });
    const title = typeof req.body?.title === "string" ? req.body.title.trim() : "";
    if (!title) return res.status(400).json({ error: "title is required" });
    if (badStatus(req.body?.status)) return res.status(400).json(badStatusError);
    const lists = hypothesisLists(req.body);
    if ("problem" in lists) return res.status(400).json({ error: lists.problem });
    const input: NewHypothesis = {
      title,
      description: typeof req.body?.description === "string" ? req.body.description : undefined,
      expectedOutcome: typeof req.body?.expectedOutcome === "string" ? req.body.expectedOutcome : undefined,
      status: (req.body?.status as HypothesisStatus | null) ?? undefined,
      relatedTechniques: lists.lists.relatedTechniques,
      relatedEventIds: lists.lists.relatedEventIds,
      relatedIocIds: lists.lists.relatedIocIds,
      assignee: typeof req.body?.assignee === "string" ? req.body.assignee : undefined,
      notes: typeof req.body?.notes === "string" ? req.body.notes : undefined,
      author: typeof req.body?.author === "string" ? req.body.author : undefined,
    };
    try {
      const hypothesis = await options.hypothesisStore.add(req.params.id, input);
      options.onHypotheses?.(req.params.id);
      await recordAnalystInput(ctx, req.params.id, "triage", "hypothesis-added", "hypothesis added");
      return res.status(201).json(hypothesis);
    } catch (err) {
      return sendPipelineError(res, err);
    }
  });

  app.patch("/cases/:id/hypotheses/:hid", async (req: Request, res: Response) => {
    if (!options.hypothesisStore) return res.status(501).json({ error: "hypotheses not configured" });
    if (badStatus(req.body?.status)) return res.status(400).json(badStatusError);
    const lists = hypothesisLists(req.body);
    if ("problem" in lists) return res.status(400).json({ error: lists.problem });
    const patch: HypothesisPatch = { ...lists.lists };
    if (typeof req.body?.title === "string") patch.title = req.body.title;
    if (typeof req.body?.description === "string") patch.description = req.body.description;
    if (typeof req.body?.expectedOutcome === "string") patch.expectedOutcome = req.body.expectedOutcome;
    if (req.body?.status != null) patch.status = req.body.status as HypothesisStatus;
    if (req.body?.acknowledgeReview === true) patch.acknowledgeReview = true; // #933 item 22
    if (typeof req.body?.assignee === "string") patch.assignee = req.body.assignee;
    if (typeof req.body?.notes === "string") patch.notes = req.body.notes;
    // Any write marks the hypothesis analystTouched, freezing it from synthesis refresh — so a body
    // with nothing usable must not write at all.
    if (Object.keys(patch).length === 0) return res.status(400).json({ error: "no valid fields to update" });
    try {
      const updated = await options.hypothesisStore.update(req.params.id, req.params.hid, patch);
      if (!updated) return res.status(404).json({ error: "hypothesis not found" });
      options.onHypotheses?.(req.params.id);
      await recordAnalystInput(ctx, req.params.id, "triage", "hypothesis-edited", "hypothesis edited");
      return res.status(200).json(updated);
    } catch (err) {
      return sendPipelineError(res, err);
    }
  });

  app.delete("/cases/:id/hypotheses/:hid", async (req: Request, res: Response) => {
    if (!options.hypothesisStore) return res.status(501).json({ error: "hypotheses not configured" });
    try {
      const removed = await options.hypothesisStore.remove(req.params.id, req.params.hid);
      if (!removed) return res.status(404).json({ error: "hypothesis not found" });
      options.onHypotheses?.(req.params.id);
      await recordAnalystInput(ctx, req.params.id, "triage", "hypothesis-removed", "hypothesis removed");
      return res.status(204).end();
    } catch (err) {
      return sendPipelineError(res, err);
    }
  });

  // Adversary group hints (#46): known ATT&CK groups ranked by technique overlap with the case —
  // offline hypothesis fuel (NOT attribution), derived on demand from the bundled MITRE Groups
  // dataset with the same scope/legitimate filtering as the report. Powers the dashboard panel.
  app.get("/cases/:id/adversary-hints", async (req: Request, res: Response) => {
    if (!options.reportWriter) return res.status(501).json({ error: "report writer not configured" });
    try {
      const body = await options.reportWriter.adversaryHints(req.params.id, requestAbortSignal(res));
      return clientGone(res) ? undefined : res.status(200).json(body); // #2119
    } catch (err) {
      return clientGone(res) ? undefined : sendPipelineError(res, err);
    }
  });

  // AI-suggest a Velociraptor VQL hunt for ONE adversary-emulation "likely next technique" (issue
  // #121). The technique hasn't been observed yet; this turns the suggestion into a runnable, fleet-
  // wide hunt to proactively detect it. Single text-only AI call, EPHEMERAL (no state change) — the
  // dashboard shows the VQL + rationale for review, then deploys via POST /velociraptor/hunt.
  app.post("/cases/:id/adversary-hints/hunt-technique", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.pipeline.hasSynthesisProvider())
      return res.status(501).json({ error: "AI provider not configured for hunt suggestions" });
    const technique = parseTechniqueHuntBody(req.body);
    if (!technique) return res.status(400).json({ error: "valid ATT&CK techniqueId required" });
    const { techniqueId, techniqueName } = technique;
    try {
      // #3211: a hunt calling an artifact this case's server lacks is kept but flagged.
      const suggestions = await flagHuntArtifacts(
        ctx,
        req.params.id,
        await options.pipeline.suggestTechniqueHunts(req.params.id, techniqueId, techniqueName),
      );
      logLine(
        `[adversary] suggested ${suggestions.length} hunt(s) for technique ${techniqueId} (${req.params.id})`,
      );
      return res.status(200).json({ suggestions });
    } catch (err) {
      return sendPipelineError(res, err, { caseId: req.params.id, onAiStatus: options.onAiStatus });
    }
  });

  // Memory-forensics "Next-Step" agent (issue #101). When the case has Volatility 3 / Rekall output
  // imported, this makes ONE text-only AI call that reads the memory evidence (process tree, malfind,
  // connections, command lines), spots anomalies, and proposes the exact next Volatility command to
  // run. EPHEMERAL (no state change). Needs an AI provider; returns [] when the case has no memory
  // evidence (the dashboard hides the panel in that case).
  app.post("/cases/:id/memory/next-steps", async (req: Request, res: Response) => {
    if (!options.pipeline || !options.pipeline.hasSynthesisProvider())
      return res.status(501).json({ error: "AI provider not configured for memory next-step suggestions" });
    try {
      const stillOpen = await openAtPress(ctx.store, req.params.id, "memory next-step suggestions"); // #3959
      const suggestions = await options.pipeline.suggestMemoryNextSteps(req.params.id);
      await stillOpen();
      logLine(`[memory] suggested ${suggestions.length} next step(s) for ${req.params.id}`);
      void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "ai",
        action: "memory-next-steps",
        detail: `suggested ${suggestions.length} next step(s)`,
      });
      return res.status(200).json({ suggestions });
    } catch (err) {
      if (err instanceof CaseClosedDuringRunError) return res.status(409).json({ error: err.message });
      return sendPipelineError(res, err, { caseId: req.params.id, onAiStatus: options.onAiStatus });
    }
  });

  // Mobile companion summary (#59): a compact, READ-ONLY projection of the case for the phone PWA
  // (/mobile) — case status, worst findings, most severe/recent events, IOC list with verdicts.
  // Same scope/legitimate filtering as the report, so the phone view agrees with the dashboard.
  app.get("/cases/:id/mobile-summary", async (req: Request, res: Response) => {
    if (!options.reportWriter) return res.status(501).json({ error: "report writer not configured" });
    try {
      const body = await options.reportWriter.mobileSummary(req.params.id, requestAbortSignal(res));
      return clientGone(res) ? undefined : res.status(200).json(body); // #2119
    } catch (err) {
      return clientGone(res) ? undefined : sendPipelineError(res, err);
    }
  });

  // Presentation / timeline-replay deck (#177): the JSON deck the slide viewer (/cases/:id/present)
  // fetches. Same scope/legitimate filtering as the report; an optional ?minSeverity= floors the
  // findings/events so the presenter can tailor the narrative (respecting the severity filter).
  app.get("/cases/:id/presentation", async (req: Request, res: Response) => {
    if (!options.reportWriter) return res.status(501).json({ error: "report writer not configured" });
    try {
      const minSeverity = parseMinSeverity(req.query.minSeverity);
      const deck = await options.reportWriter.presentation(req.params.id, { minSeverity });
      return clientGone(res) ? undefined : res.status(200).json(deck); // #2119
    } catch (err) {
      return clientGone(res) ? undefined : sendPipelineError(res, err);
    }
  });

  // Standalone, self-contained HTML slide deck (#177) — works offline with no server. Embeds the
  // deck JSON into the viewer page so a stakeholder can open it directly. The deck is escaped so
  // case content can never break out of the <script> (no `</script>` injection).
  app.get("/cases/:id/present/export", async (req: Request, res: Response) => {
    if (!options.reportWriter) return res.status(501).json({ error: "report writer not configured" });
    try {
      const minSeverity = parseMinSeverity(req.query.minSeverity);
      const deck = await options.reportWriter.presentation(req.params.id, { minSeverity });
      if (clientGone(res)) return; // #2119
      // The exported deck stays self-contained: embed the sink guard that the live page loads from
      // /js. Nonces let the attachment survive this response's CSP and are harmless when the saved
      // file is later opened without a CSP header.
      // Defanged and checked at the export boundary (#892, #1006) — see presentationExport.ts.
      // Shipped with its findings: the warning is in the file and on the activity log.
      const { html, evidenceSafety } = await renderStandalonePresentationChecked(
        await options.reportWriter.filteredState(req.params.id, false, requestAbortSignal(res)),
        deck,
        String(res.locals.cspNonce ?? ""),
      );
      logEvidenceSafety(options, req.params.id, "presentation", evidenceSafety);
      if (clientGone(res)) return;
      const filename = `presentation-${req.params.id.replace(/[^a-zA-Z0-9._-]/g, "_")}.html`;
      res.type("html").set("Content-Disposition", `attachment; filename="${filename}"`).send(html);
    } catch (err) {
      return clientGone(res) ? undefined : sendPipelineError(res, err);
    }
  });

  // Presentation / timeline-replay mode (#177): a read-only, step-through slide viewer for handoff
  // briefings and executive walkthroughs. The static page reads the case id from its own URL path
  // and fetches GET /cases/:id/presentation. Self-contained (inline CSS+JS), so the same file also
  // backs the offline standalone-HTML export (which just embeds the deck via window.__DECK__).
  app.get("/cases/:id/present", async (_req, res) => {
    const html = await readPublicAsset("present.html", "utf8");
    res.type("html").send(withNonce(html, String(res.locals.cspNonce ?? "")));
  });
}
