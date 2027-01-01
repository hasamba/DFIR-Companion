import type { Express, Request, Response } from "express";
import { withStalledLaunches } from "../analysis/ai/watson/velo/launchResolve.js";
import { requestAuthentication } from "../auth/types.js";
import { WATSON_TURN_TEXT_MAX } from "../analysis/ai/watson/chatStore.js";
import { addAnswerAsQuestion } from "../analysis/ai/watson/addQuestion.js";
import { startNewThread } from "../analysis/ai/watson/thread.js";
import {
  applyWatsonProposal,
  WatsonProposalConflict,
  WatsonProposalNotFoundError,
  WatsonProposalStateError,
  type WatsonProposalAction,
  type WriterDeps,
} from "../analysis/ai/watson/proposals.js";
import { WatsonRiskNotAccepted } from "../analysis/ai/watson/proposalErrors.js";
import type { WatsonRoundDeps } from "../analysis/ai/watson/pipelineRound.js";
import { newWatsonId } from "../analysis/ai/watson/roundProposals.js";
import { WatsonAiOff, WatsonCostLimitReached } from "../analysis/ai/watson/round.js";
import { WatsonRosterUnreadable } from "../analysis/ai/watson/rosterRead.js";
import type { WatsonChat, WatsonPaste } from "../analysis/ai/watson/types.js";
import { sendPipelineError } from "./presidioApproval.js";
import type { RouteContext } from "./context.js";
import { caseVeloConnected, watsonProposalDeps, watsonRoundDeps } from "./watsonDeps.js";
import { ingestWatsonPaste } from "./watsonPasteIngest.js";
import { isPasteRefusal, readPasteBody, type PasteBody } from "./watsonPasteBody.js";
import {
  registerWatsonMessageRoutes,
  watsonRunOrRefuse,
  WatsonRouteRefusal,
  type WatsonRun,
} from "./watsonMessage.js";
import { watsonRuns } from "../analysis/ai/watson/runRegistry.js";
import type { WatsonReactor } from "../analysis/ai/watson/reactor.js";
import { parseApplyBody, registerWatsonVeloLaunchRoutes } from "./watsonVeloLaunch.js";
import { registerWatsonAutoChainRoutes } from "./watsonAutoChain.js";
import { logActivity, logActivityWithWarning } from "../analysis/activityLog.js";
import {
  isWatsonRunMode,
  watsonModeDetail,
  watsonModePatch,
  watsonRunMode,
} from "../analysis/ai/watson/runMode.js";
import { receiveWebEvidence } from "./importReceipt.js";
import { ingestRows, withPasteIngest } from "../analysis/ai/watson/pasteIngestChat.js";

/**
 * Watson, the per-case AI investigation chat (all under /cases/:id/watson). Team policy needs no code
 * here: GET is a read, every POST a write. A closed or archived case refuses the POSTs by default
 * (composition/caseWriteAllowlist.ts), and this file adds nothing to that allowlist.
 *
 *   GET  /watson                         the chat, with running: the active round or null
 *   GET  /watson/history?before=&limit= older turns from the full history file, oldest first: { turns, more }
 *   POST /watson/message                 one analyst message → one round (a model call); an
 *                                        Idempotency-Key dedupes a resend (routes/watsonMessage.ts)
 *   POST /watson/cancel                  stop the case's running and queued rounds → { cancelled }
 *   POST /watson/paste                   store pasted text or a text file as case evidence, then a round
 *   POST /watson/proposals/:pid/:action  apply | reject | undo one proposal; {acceptRisk} for a risky launch
 *   POST /watson/turns/:tid/add-question add a turn's free-form answer to the open questions (no model call)
 *   POST /watson/new-thread              start a fresh chat thread; Watson's memory stays (no model call)
 *   POST /watson/mode {mode}             switch the case's run mode, approve | auto → { mode } (no model call)
 *   POST /watson/auto-chain {max}        the case's Auto chain limit; /auto-chain/stop stops the chain
 *                                        (routes/watsonAutoChain.ts, no model call)
 *
 * A paste is stored as evidence and, in a format a built-in importer reads, parsed into rows whose
 * tagger promotions wait as Watson proposals (routes/watsonPasteIngest.ts). It never starts a
 * synthesis: the case's conclusions are marked out of date instead (#1599).
 */

const PROPOSAL_ACTIONS: readonly string[] = ["apply", "reject", "undo"];
const HISTORY_PAGE_DEFAULT = 100;
const HISTORY_PAGE_MAX = 200;
const DEFAULT_PASTE_NAME = "pasted-text.txt";
const FILENAME_MAX = 200;
/** Set on a paste response once the text is saved as evidence, so a failed round can say so. */
export const PASTE_STORED_HEADER = "X-Watson-Paste-Stored";

/** Newline-separated lines, counting a final line with no newline; no array of lines is built. */
export function countLines(text: string): number {
  if (!text) return 0;
  let lines = 0;
  for (let at = text.indexOf("\n"); at !== -1; at = text.indexOf("\n", at + 1)) lines++;
  return text.endsWith("\n") ? lines : lines + 1;
}

const stringOrEmpty = (v: unknown): string => (typeof v === "string" ? v : "");

function actorName(req: Request): string {
  return requestAuthentication(req)?.identity.displayName ?? "analyst";
}

export function registerWatsonRoutes(app: Express, ctx: RouteContext): void {
  const { options, store } = ctx;

  const caseMissing = async (caseId: string): Promise<boolean> =>
    (await store.getCaseMeta(caseId).catch(() => null)) === null;

  /** The model Watson uses and the limits, read per request so a Settings change applies at once. */
  const roundDeps = (): WatsonRoundDeps | undefined => watsonRoundDeps(ctx);
  registerWatsonVeloLaunchRoutes(app, ctx, sendWatsonError); // before /proposals/:pid/:action
  registerWatsonAutoChainRoutes(app, ctx, sendWatsonError);

  /** What applying a proposal (or adding an answer as a question) needs; undefined when not wired. */
  const proposalDeps = (): WriterDeps | undefined => watsonProposalDeps(ctx);

  function sendWatsonError(res: Response, err: unknown): Response {
    if (err instanceof WatsonRiskNotAccepted)
      return res.status(409).json({ error: err.message, riskReasons: err.reasons });
    if (
      err instanceof WatsonAiOff ||
      err instanceof WatsonCostLimitReached ||
      err instanceof WatsonProposalStateError ||
      err instanceof WatsonProposalConflict ||
      err instanceof WatsonRosterUnreadable
    ) {
      return res.status(409).json({ error: err.message });
    }
    if (err instanceof WatsonProposalNotFoundError) return res.status(404).json({ error: err.message });
    return sendPipelineError(res, err); // a Presidio hold answers 409 with its findings; the rest is a 500
  }

  /** The checks every model-calling route makes before it saves anything. Null means "go ahead". */
  async function refuseBeforeWork(res: Response, caseId: string): Promise<WatsonRun | null> {
    try {
      return await watsonRunOrRefuse(ctx, caseId);
    } catch (err) {
      if (!(err instanceof WatsonRouteRefusal)) throw err;
      res.status(err.status).json({ error: err.message });
      return null;
    }
  }

  app.get("/cases/:id/watson", async (req: Request, res: Response) => {
    if (!options.watsonChatStore) return res.status(501).json({ error: "Watson is not configured" });
    if (await caseMissing(req.params.id)) return res.status(404).json({ error: "case not found" });
    try {
      // providerConfigured: false tells the dashboard to hide the panel; the chat stays readable.
      const chat = await options.watsonChatStore.load(req.params.id);
      const runMode = watsonRunMode(await ctx.getControl(req.params.id));
      const veloConnected = caseVeloConnected(ctx, req.params.id);
      // The footer names the model Watson talks to (read per request, like the round itself).
      const model = options.watsonProvider?.();
      return res.status(200).json({
        ...withStalledLaunches(req.params.id, chat),
        providerConfigured: !!roundDeps() && !!options.pipeline,
        runMode,
        veloConnected,
        watsonModel: model ? { provider: model.name, model: model.model } : null,
        // A reaction round that is due and will run (#3871): the panel shows Watson as working.
        reactionDue:
          (await (app.locals.watsonReactor as WatsonReactor | undefined)?.dueFor(req.params.id, chat)) ??
          null,
        running: watsonRuns.status(req.params.id), // memory only: null after a restart
      });
    } catch (err) {
      return sendPipelineError(res, err);
    }
  });

  app.get("/cases/:id/watson/history", async (req: Request, res: Response) => {
    if (!options.watsonChatStore) return res.status(501).json({ error: "Watson is not configured" });
    if (await caseMissing(req.params.id)) return res.status(404).json({ error: "case not found" });
    const before = stringOrEmpty(req.query.before);
    const asked = Number.parseInt(stringOrEmpty(req.query.limit), 10);
    const limit = Number.isFinite(asked)
      ? Math.min(HISTORY_PAGE_MAX, Math.max(1, asked))
      : HISTORY_PAGE_DEFAULT;
    try {
      const page = await options.watsonChatStore.history.page(req.params.id, {
        ...(before ? { before } : {}),
        limit,
      });
      return res.status(200).json(page);
    } catch (err) {
      return sendPipelineError(res, err);
    }
  });

  registerWatsonMessageRoutes(app, ctx, sendWatsonError); // POST /message and POST /cancel

  app.post("/cases/:id/watson/paste", async (req: Request, res: Response) => {
    const caseId = req.params.id;
    // Typed text, or an attached file's bytes kept as the evidence (#3243).
    const body = readPasteBody(req.body);
    if (isPasteRefusal(body)) return res.status(body.status).json({ error: body.error });
    const run = await refuseBeforeWork(res, caseId);
    if (!run) return res;
    // One line: the name is printed in Watson's prompt and in the chat.
    const filename =
      stringOrEmpty(req.body?.filename)
        .replace(/[\r\n]+/g, " ")
        .trim()
        .slice(0, FILENAME_MAX) || DEFAULT_PASTE_NAME;
    const note = stringOrEmpty(req.body?.message)
      .trim()
      .slice(0, WATSON_TURN_TEXT_MAX - 200);
    const actor = actorName(req);
    try {
      const { paste, heldIds } = await storePaste(caseId, filename, body, actor);
      res.setHeader(PASTE_STORED_HEADER, "1");
      await ctx.markConclusionsOutOfDate(caseId, "Watson paste stored");
      const lead = `Pasted ${paste.filename} (${paste.lines} lines, ${paste.bytes} bytes).`;
      const chat = await run.pipeline.watsonRound(
        caseId,
        {
          text: note ? `${lead}\n${note}` : lead,
          actor,
          source: "dashboard" as const,
          pasteId: paste.id,
          ...(heldIds.length ? { pasteProposalIds: heldIds } : {}),
        },
        run.deps,
      );
      return res.status(200).json(withStalledLaunches(caseId, chat));
    } catch (err) {
      return sendWatsonError(res, err);
    } finally {
      options.onWatson?.(caseId);
    }
  });

  /**
   * Save the text as case evidence (imports/ + custody) — an attached file as its original bytes,
   * so the custody hash matches the analyst's copy (#3243) — parse it into rows when a built-in importer
   * reads its format (routes/watsonPasteIngest.ts), log the import with the parsed row count, then
   * record the paste on the chat with what parsing did: one update, before the round runs.
   */
  async function storePaste(
    caseId: string,
    filename: string,
    { text, bytes, original }: PasteBody,
    actor: string,
  ): Promise<{ paste: WatsonPaste; heldIds: string[] }> {
    const seq = await store.nextImportSeq(caseId);
    const safeName = filename.replace(/[^\w.-]+/g, "_").slice(0, 80) || DEFAULT_PASTE_NAME;
    const storedName = `${String(seq).padStart(4, "0")}_${safeName}`;
    const at = new Date().toISOString();
    const arrived = original ?? Buffer.from(text, "utf8");
    await receiveWebEvidence(options.custodyStore, caseId, "watson-paste", arrived, filename);
    const provenance = { source: "watson-chat", trigger: "watson-paste", collectedBy: actor };
    if (original) await store.saveRawImport(caseId, storedName, original, provenance);
    else await store.saveImport(caseId, storedName, text, provenance);
    const paste: WatsonPaste = {
      id: newWatsonId("wf"),
      storedName,
      filename,
      bytes,
      lines: countLines(text),
      at,
    };
    const ingest = await ingestWatsonPaste(ctx, caseId, paste, text);
    await store.appendImport(caseId, {
      caseId,
      sequenceNumber: seq,
      importedAt: at,
      filename: storedName,
      originalName: filename,
      rows: ingestRows(ingest),
      bytes,
    });
    const chat = await options.watsonChatStore!.update(caseId, (c: WatsonChat) =>
      withPasteIngest(c, paste, ingest),
    );
    // The held promotions this paste created: Auto mode may apply them after the round.
    const heldIds = chat.turns.find((t) => t.role === "system" && t.pasteId === paste.id)?.proposalIds ?? [];
    return { paste, heldIds };
  }

  app.post("/cases/:id/watson/proposals/:pid/:action", async (req: Request, res: Response) => {
    const caseId = req.params.id;
    const action = req.params.action;
    if (!PROPOSAL_ACTIONS.includes(action)) {
      return res.status(400).json({ error: "action must be apply, reject or undo" });
    }
    const body = parseApplyBody(req.body); // acceptRisk: a risky launch's explicit acceptance (Task 9)
    if (!body) return res.status(400).json({ error: "acceptRisk must be true or false" });
    const deps = proposalDeps();
    if (!deps) return res.status(501).json({ error: "Watson is not configured" });
    if (await caseMissing(caseId)) return res.status(404).json({ error: "case not found" });
    try {
      const result = await applyWatsonProposal(
        deps,
        caseId,
        req.params.pid,
        action as WatsonProposalAction,
        actorName(req),
        { acceptRisk: body.acceptRisk },
      );
      // The overview state has no forensic timeline, so only the key questions go out.
      if (result.state) options.onStateChanged?.(caseId);
      return res.status(200).json({
        chat: result.chat,
        ...(result.state ? { state: { keyQuestions: result.state.keyQuestions } } : {}),
      });
    } catch (err) {
      return sendWatsonError(res, err);
    } finally {
      options.onWatson?.(caseId);
    }
  });

  app.post("/cases/:id/watson/turns/:tid/add-question", async (req: Request, res: Response) => {
    const caseId = req.params.id;
    const deps = proposalDeps();
    if (!deps) return res.status(501).json({ error: "Watson is not configured" });
    if (await caseMissing(caseId)) return res.status(404).json({ error: "case not found" });
    try {
      const result = await addAnswerAsQuestion(deps, caseId, req.params.tid, actorName(req));
      options.onStateChanged?.(caseId);
      const chat = withStalledLaunches(caseId, result.chat);
      return res.status(200).json({ chat, state: { keyQuestions: result.state.keyQuestions } });
    } catch (err) {
      return sendWatsonError(res, err);
    } finally {
      options.onWatson?.(caseId);
    }
  });

  app.post("/cases/:id/watson/mode", async (req: Request, res: Response) => {
    const caseId = req.params.id;
    const mode: unknown = req.body?.mode;
    if (!isWatsonRunMode(mode)) return res.status(400).json({ error: "mode must be approve or auto" });
    if (await caseMissing(caseId)) return res.status(404).json({ error: "case not found" });
    try {
      if (watsonRunMode(await ctx.getControl(caseId)) === mode) return res.status(200).json({ mode });
      const auth = requestAuthentication(req);
      const actor = actorName(req);
      // The audit is written BEFORE the switch (G15): a switch is never left unaudited (an audit
      // that cannot be written refuses the switch), and a failed switch is audited as failed.
      const entry = { actor, category: "ai" as const, action: "watson.mode", detail: watsonModeDetail(mode) };
      const unaudited = await logActivityWithWarning(
        options.activityLogStore,
        options.onActivity,
        caseId,
        entry,
      );
      if (unaudited) return res.status(503).json({ error: `Watson's mode did not change: ${unaudited}` });
      try {
        await ctx.setControl(caseId, watsonModePatch(mode, { id: auth?.identity.id, name: actor }));
      } catch (err) {
        const failed = { ...entry, detail: `${entry.detail} (the switch failed)`, outcome: "error" as const };
        await logActivity(options.activityLogStore, options.onActivity, caseId, failed);
        throw err;
      }
      return res.status(200).json({ mode });
    } catch (err) {
      return sendWatsonError(res, err);
    } finally {
      options.onWatson?.(caseId);
    }
  });

  app.post("/cases/:id/watson/new-thread", async (req: Request, res: Response) => {
    const caseId = req.params.id;
    if (!options.watsonChatStore) return res.status(501).json({ error: "Watson is not configured" });
    if (await caseMissing(caseId)) return res.status(404).json({ error: "case not found" });
    try {
      return res
        .status(200)
        .json(withStalledLaunches(caseId, await startNewThread(options.watsonChatStore, caseId)));
    } catch (err) {
      return sendWatsonError(res, err);
    } finally {
      options.onWatson?.(caseId);
    }
  });
}
