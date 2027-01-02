import type { Express, Request, Response } from "express";
import { clientGone, requestAbortSignal } from "../http/requestAbort.js";
import { renderHandoffMarkdown } from "../reports/handoffMarkdown.js";
import {
  HandoffCheckpointConflict,
  HandoffCheckpointStore,
  newCheckpointId,
  type HandoffCheckpoint,
} from "../analysis/handoffCheckpointStore.js";
import { logActivity } from "../analysis/activityLog.js";
import {
  baselineOf,
  briefOf,
  forensicRowReader,
  loadHandoffCase,
  openWorkInputs,
  sinceHandoffOf,
} from "./handoffLoad.js";
import { analystPromptText } from "./analystInput.js";
import type { RouteContext } from "./context.js";
import { answerCaseFailure } from "./archiveFailure.js";
import { requestAuthentication } from "../auth/types.js";
import { humanIdentityFor } from "./evidenceAttestation.js";

const NOTE_MAX = 4000;
const AUTHOR_MAX = 120;
const REQUEST_ID_MAX = 120;
const PUBLISH_TRIES = 3;

/**
 * The shift-handoff brief (#1406) and published handoffs (#3239).
 *   - GET  /cases/:id/handoff                        → { brief, markdown, latestCheckpoint }
 *   - GET  /cases/:id/handoff/checkpoints            → { checkpoints } newest first
 *   - POST /cases/:id/handoff/checkpoints            → publish { note?, author?, requestId? }
 *   - GET  /cases/:id/handoff/checkpoints/:cid       → { checkpoint, sinceHandoff }
 *
 * The live brief is derived on every call from the case's state and side stores. A published
 * checkpoint freezes that brief, its Markdown and the note, and keeps a baseline the "since handoff"
 * list is computed against — the same list for every analyst. A typed note is also added to the
 * notebook as a `handoff` entry (the existing note flow), after the checkpoint is stored.
 * Reads: the overview (never the whole case) and, for open collection requests, only the forensic
 * rows of the hosts those requests name. The super-timeline is never read.
 */
export function registerHandoffRoutes(app: Express, ctx: RouteContext): void {
  const { options, store } = ctx;
  const checkpoints = new HandoffCheckpointStore(store);

  app.get("/cases/:id/handoff", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    try {
      const caseId = req.params.id;
      const signal = requestAbortSignal(res);
      const hc = await loadHandoffCase(ctx, caseId);
      const [inputs, latest] = await Promise.all([
        openWorkInputs(ctx, caseId, hc, signal),
        checkpoints.latest(caseId).catch(() => null),
      ]);
      if (clientGone(res)) return; // #2121
      const brief = briefOf(hc, inputs);
      return res.status(200).json({
        brief,
        markdown: renderHandoffMarkdown(brief),
        latestCheckpoint: latest ? summary(latest) : null,
      });
    } catch (err) {
      if (clientGone(res)) return undefined;
      return answerCaseFailure(res, err, req.params.id);
    }
  });

  app.get("/cases/:id/handoff/checkpoints", async (req: Request, res: Response) => {
    try {
      if (!(await store.caseExists(req.params.id)))
        return res.status(404).json({ error: `case ${req.params.id} does not exist` });
      return res.status(200).json({ checkpoints: await checkpoints.list(req.params.id) });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.post("/cases/:id/handoff/checkpoints", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    const caseId = req.params.id;
    const note = typeof req.body?.note === "string" ? req.body.note.trim() : "";
    if (note.length > NOTE_MAX)
      return res.status(400).json({ error: `note is longer than ${NOTE_MAX} characters` });
    const requestId =
      typeof req.body?.requestId === "string" ? req.body.requestId.trim().slice(0, REQUEST_ID_MAX) : "";
    try {
      if (!(await store.caseExists(caseId)))
        return res.status(404).json({ error: `case ${caseId} does not exist` });
      const author = await resolveAuthor(ctx, caseId, req.body?.author, req);
      const record = await buildCoherentCheckpoint(ctx, caseId, { note, author, requestId });
      if (!record)
        return res
          .status(409)
          .json({ error: "the case changed while the handoff was being published — try again" });
      const { checkpoint, created } = await checkpoints.publish(caseId, record);
      const before = await analystPromptText(ctx, caseId);
      const noteSaved = created && note ? await addNote(ctx, caseId, note, author) : true;
      if (created)
        await logActivity(options.activityLogStore, options.onActivity, caseId, {
          category: "collaboration",
          action: "handoff-published",
          actor: author,
          detail: `Published a shift handoff (${checkpoint.id})`,
          targetType: "handoff",
          targetId: checkpoint.id,
        });
      // The note went to the notebook, which the next synthesis reads when the case says so.
      if (before !== (await analystPromptText(ctx, caseId)))
        await ctx.markConclusionsOutOfDate(caseId, "handoff note added");
      return res.status(created ? 201 : 200).json({ checkpoint: summary(checkpoint), created, noteSaved });
    } catch (err) {
      if (err instanceof HandoffCheckpointConflict) return res.status(409).json({ error: err.message });
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.get("/cases/:id/handoff/checkpoints/:cid", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    try {
      const caseId = req.params.id;
      const checkpoint = await checkpoints.get(caseId, req.params.cid);
      if (!checkpoint)
        return res.status(404).json({ error: `no published handoff ${req.params.cid} in case ${caseId}` });
      const { baseline: _baseline, requestId: _requestId, ...frozen } = checkpoint;
      // The frozen brief opens even when the live comparison fails.
      let sinceHandoff: Awaited<ReturnType<typeof sinceHandoffOf>> | { error: string };
      try {
        const hc = await loadHandoffCase(ctx, caseId);
        const reader = forensicRowReader(options.stateStore, caseId);
        sinceHandoff = await sinceHandoffOf(checkpoint, hc, reader, requestAbortSignal(res));
      } catch (err) {
        sinceHandoff = { error: (err as Error).message };
      }
      if (clientGone(res)) return;
      return res.status(200).json({ checkpoint: frozen, sinceHandoff });
    } catch (err) {
      return clientGone(res) ? undefined : res.status(500).json({ error: (err as Error).message });
    }
  });
}

const summary = (c: HandoffCheckpoint) => ({
  id: c.id,
  publishedAt: c.publishedAt,
  publishedBy: c.publishedBy,
});

/**
 * Who published: the signed-in identity when team auth is on (a fixed record must not carry a name
 * the browser typed), else the name the dashboard sends, else the case investigator.
 */
async function resolveAuthor(
  ctx: RouteContext,
  caseId: string,
  requested: unknown,
  req: Request,
): Promise<string> {
  const signedIn = ctx.options.teamAuth ? humanIdentityFor(requestAuthentication(req), true) : null;
  if (signedIn?.trim()) return signedIn.trim().slice(0, AUTHOR_MAX);
  const explicit = typeof requested === "string" ? requested.trim() : "";
  if (explicit) return explicit.slice(0, AUTHOR_MAX);
  const meta = await ctx.store.getCaseMeta(caseId);
  return meta?.investigator?.trim().slice(0, AUTHOR_MAX) || "analyst";
}

/** The note also goes to the notebook (the existing handoff-note flow). False when that write failed. */
async function addNote(ctx: RouteContext, caseId: string, note: string, author: string): Promise<boolean> {
  if (!ctx.options.notebookStore) return false;
  try {
    await ctx.options.notebookStore.add(caseId, { text: note, type: "handoff", author });
    ctx.options.onNotebook?.(caseId);
    return true;
  } catch {
    return false; // the checkpoint stands, and it carries the note
  }
}

/**
 * Build the checkpoint from ONE coherent moment: the case's state stamp and last import are read
 * before and after the reads that feed the brief; if either moved (an import or a synthesis landed
 * in between), the build is redone. Null after PUBLISH_TRIES attempts.
 */
async function buildCoherentCheckpoint(
  ctx: RouteContext,
  caseId: string,
  input: { note: string; author: string; requestId: string },
): Promise<HandoffCheckpoint | null> {
  const stamp = async (): Promise<string> => {
    const [overview, importMeta] = await Promise.all([
      ctx.options.stateStore!.loadOverview(caseId),
      ctx.options.importMetaStore?.load(caseId),
    ]);
    return `${overview.updatedAt}|${importMeta?.lastImportedAt ?? ""}`;
  };
  for (let attempt = 0; attempt < PUBLISH_TRIES; attempt++) {
    const hc = await loadHandoffCase(ctx, caseId);
    const before = `${hc.state.updatedAt}|${hc.importMeta?.lastImportedAt ?? ""}`;
    const inputs = await openWorkInputs(ctx, caseId, hc);
    if ((await stamp()) !== before) continue;
    const publishedAt = new Date().toISOString();
    const publishing = { note: input.note, author: input.author, at: publishedAt };
    const brief = briefOf(hc, { ...inputs, publishing });
    return {
      version: 1,
      id: newCheckpointId(publishedAt),
      ...(input.requestId ? { requestId: input.requestId } : {}),
      publishedAt,
      publishedBy: input.author,
      note: input.note,
      brief,
      markdown: renderHandoffMarkdown(brief),
      baseline: baselineOf(hc, inputs.collections ?? []),
    };
  }
  return null;
}
