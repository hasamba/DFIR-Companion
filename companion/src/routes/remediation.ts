import type { Express, Request, Response } from "express";
import { logActivity } from "../analysis/activityLog.js";
import { clientGone, requestAbortSignal } from "../http/requestAbort.js";
import {
  RESIDUAL_RISK_STATUSES,
  taskLinkState,
  validateBoundaryInput,
  type RemediationBoundary,
  type ResidualRiskStatus,
} from "../analysis/remediationBoundary.js";
import { runRemediationVerify } from "../analysis/remediationRun.js";
import { receiptIsStale } from "../analysis/remediationVerify.js";
import type { ForensicEvent } from "../analysis/stateTypes.js";
import type { StateStore } from "../analysis/stateStore.js";
import type { RouteContext } from "./context.js";
import { caseOpenState } from "./caseOpenState.js";

// Post-remediation recurrence checks (#930 item 9 — #969). The analyst declares a boundary,
// triggers a verify (facts and a receipt, never a verdict), attaches evidence, and records the
// residual-risk status against a receipt. Nothing here runs on its own, alerts, isolates, deletes
// or re-checks; the only automatic thing is the arithmetic of the read.
const ATTACH_PER_CALL_MAX = 50;

export function registerRemediationRoutes(app: Express, ctx: RouteContext): void {
  const { options } = ctx;
  const store = () => options.remediationStore;

  const withMarks = async (caseId: string, boundaries: RemediationBoundary[], signal?: AbortSignal) => {
    const tasks = options.playbookStore ? await options.playbookStore.load(caseId).catch(() => []) : [];
    // The high-water mark only decides whether a receipt is stale: with no receipt, nothing reads it.
    const current = boundaries.some((b) => b.receipts.length) ? await currentHighWater(caseId, signal) : null;
    return boundaries.map((b) => ({
      ...b,
      taskLink: taskLinkState(b.task, tasks),
      receipts: b.receipts.map((r) => ({ ...r, stale: current ? receiptIsStale(r, current) : false })),
    }));
  };

  // #3506: the forensic row count and `updatedAt` without loading every forensic row and IOC — the
  // overview without them plus the stored row count. The two reads are not one snapshot, so they
  // count only when the case's read revision did not move across them; otherwise (or when the
  // revision cannot be known) the whole case is read as before — through the shared case-open state
  // for the GET (`signal`), a fresh load for a write's answer.
  const forensicHighWater = async (stateStore: StateStore, caseId: string, signal?: AbortSignal) => {
    const reader = caseOpenState(ctx.store, stateStore);
    const before = await reader.readRevision(caseId);
    if (before) {
      const [overview, page] = await Promise.all([
        stateStore.loadOverviewWithoutIocs(caseId),
        stateStore.queryForensicTimeline(caseId, { limit: 0, includeTotal: true }),
      ]);
      if (page.total >= 0 && (await reader.readRevision(caseId)) === before)
        return { rows: page.total, updatedAt: overview.updatedAt ?? "" };
    }
    const state = signal ? await reader.load(caseId, { signal }) : await stateStore.load(caseId);
    return { rows: state.forensicTimeline.length, updatedAt: state.updatedAt ?? "" };
  };

  const currentHighWater = async (caseId: string, signal?: AbortSignal) => {
    if (!options.stateStore || !options.superTimelineStore) return null;
    try {
      const [forensic, meta] = await Promise.all([
        forensicHighWater(options.stateStore, caseId, signal),
        options.superTimelineStore.meta(caseId),
      ]);
      return { forensic, super: { rows: meta.rows, generation: meta.generation } };
    } catch {
      return null;
    }
  };

  app.get("/cases/:id/remediation", async (req: Request, res: Response) => {
    const s = store();
    if (!s) return res.status(501).json({ error: "remediation store not configured" });
    try {
      return res.status(200).json({
        boundaries: await withMarks(req.params.id, await s.load(req.params.id), requestAbortSignal(res)),
      });
    } catch (err) {
      return clientGone(res) ? undefined : res.status(500).json({ error: (err as Error).message });
    }
  });

  app.post("/cases/:id/remediation", async (req: Request, res: Response) => {
    const s = store();
    if (!s) return res.status(501).json({ error: "remediation store not configured" });
    if (!(await ctx.store.caseExists(req.params.id)))
      return res.status(404).json({ error: "case not found" });
    const v = validateBoundaryInput(req.body ?? {}, new Date().toISOString());
    if (!v.ok) return res.status(400).json({ error: v.error });
    try {
      const out = await s.declare(req.params.id, v.boundary);
      if (out === "full")
        return res.status(400).json({ error: "this case already holds the maximum number of boundaries" });
      void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "triage",
        action: "remediation-declared",
        actor: v.boundary.declaredBy ?? "",
        detail: `${v.boundary.artifact.kind} ${v.boundary.artifact.value} on ${v.boundary.host} at ${v.boundary.remediatedAt}`,
        targetType: "remediation",
        targetId: v.boundary.id,
      });
      return res.status(201).json({ boundary: out });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.delete("/cases/:id/remediation/:bid", async (req: Request, res: Response) => {
    const s = store();
    if (!s) return res.status(501).json({ error: "remediation store not configured" });
    try {
      return (await s.remove(req.params.id, req.params.bid))
        ? res.status(204).end()
        : res.status(404).json({ error: "boundary not found" });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.post("/cases/:id/remediation/:bid/verify", async (req: Request, res: Response) => {
    const s = store();
    if (!s || !options.stateStore || !options.superTimelineStore)
      return res.status(501).json({ error: "remediation verify not configured" });
    try {
      const boundary = (await s.load(req.params.id)).find((b) => b.id === req.params.bid);
      if (!boundary) return res.status(404).json({ error: "boundary not found" });
      const facts = await runRemediationVerify(
        {
          state: options.stateStore,
          superTimeline: {
            meta: (c) => options.superTimelineStore!.meta(c),
            scanWindow: (c, t, budget) => options.superTimelineStore!.scanWindow(c, t, budget),
            cap: options.superTimelineStore.cap,
          },
          ...(options.clockSkewStore ? { clockSkew: options.clockSkewStore } : {}),
          ...(options.importMetaStore ? { importMeta: options.importMetaStore } : {}),
          ...(options.assetOverridesStore ? { assetOverrides: options.assetOverridesStore } : {}),
          ...(options.velociraptorClientStore ? { fleet: options.velociraptorClientStore } : {}),
          ...(options.hostDuplicateDismissalStore ? { dismissals: options.hostDuplicateDismissalStore } : {}),
        },
        req.params.id,
        boundary,
      );
      if (!(await s.addReceipt(req.params.id, boundary.id, facts.receipt)))
        return res
          .status(409)
          .json({ error: "the boundary was deleted while the check ran; nothing was recorded" });
      return res.status(200).json(facts);
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.patch("/cases/:id/remediation/:bid/status", async (req: Request, res: Response) => {
    const s = store();
    if (!s) return res.status(501).json({ error: "remediation store not configured" });
    const status = req.body?.status as ResidualRiskStatus;
    if (!(RESIDUAL_RISK_STATUSES as readonly string[]).includes(status))
      return res.status(400).json({ error: `status must be one of ${RESIDUAL_RISK_STATUSES.join(", ")}` });
    const receiptId = typeof req.body?.receiptId === "string" ? req.body.receiptId : "";
    if (status !== "unreviewed" && !receiptId)
      return res
        .status(400)
        .json({ error: "a status other than unreviewed must name the receipt it was read against" });
    const note = typeof req.body?.note === "string" ? req.body.note : undefined;
    const overrideNote = typeof req.body?.override === "string" ? req.body.override.trim() : "";
    try {
      // Validation and the write happen under one lock in the store: the receipt named must be
      // on the boundary at commit time, and the override rule is judged against that receipt.
      const out = await s.setStatus(req.params.id, req.params.bid, {
        status,
        ...(note !== undefined ? { note } : {}),
        ...(overrideNote ? { overrideNote } : {}),
        ...(receiptId ? { receiptId } : {}),
        at: new Date().toISOString(),
      });
      if (!out.ok) {
        if (out.code === "missing") return res.status(404).json({ error: "boundary not found" });
        if (out.code === "receipt-missing")
          return res.status(404).json({ error: "receipt not found on this boundary" });
        return res.status(409).json({
          error: `checked-not-observed needs an override note: ${(out.reasons ?? []).join("; ")}`,
          reasons: out.reasons ?? [],
        });
      }
      const boundary = out.boundary;
      const next = boundary;
      void logActivity(options.activityLogStore, options.onActivity, req.params.id, {
        category: "triage",
        action: "remediation-status",
        actor: typeof req.body?.updatedBy === "string" ? req.body.updatedBy : "",
        detail: `${boundary.artifact.kind} ${boundary.artifact.value} on ${boundary.host}: ${status}${receiptId ? ` (receipt ${receiptId})` : ""}`,
        targetType: "remediation",
        targetId: boundary.id,
      });
      return res.status(200).json({ boundary: (await withMarks(req.params.id, [next]))[0] });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.post("/cases/:id/remediation/:bid/attach", async (req: Request, res: Response) => {
    const s = store();
    if (!s || !options.stateStore) return res.status(501).json({ error: "remediation store not configured" });
    const ids: string[] = Array.isArray(req.body?.eventIds)
      ? [...new Set((req.body.eventIds as unknown[]).map((x) => String(x).trim()).filter(Boolean))]
      : [];
    if (!ids.length) return res.status(400).json({ error: "eventIds is required" });
    if (ids.length > ATTACH_PER_CALL_MAX)
      return res.status(400).json({ error: `attach at most ${ATTACH_PER_CALL_MAX} events per call` });
    try {
      const boundary = (await s.load(req.params.id)).find((b) => b.id === req.params.bid);
      if (!boundary) return res.status(404).json({ error: "boundary not found" });
      // Capacity first: a promotion is permanent, so nothing is promoted for an attach the
      // evidence bound would refuse.
      if ((await s.canAttach(req.params.id, boundary.id, ids)) === "full")
        return res
          .status(400)
          .json({ error: "this boundary already holds the maximum number of evidence rows" });
      const state = await options.stateStore.load(req.params.id);
      const forensic = new Set(state.forensicTimeline.map((e) => e.id));
      const toPromote: ForensicEvent[] = [];
      for (const id of ids) {
        if (forensic.has(id)) continue;
        const row = options.superTimelineStore
          ? await options.superTimelineStore.get(req.params.id, id)
          : null;
        if (!row)
          return res
            .status(404)
            .json({ error: `event ${id} is in neither the forensic timeline nor the super-timeline` });
        toPromote.push(row);
      }
      // A super-timeline row enters the case the way every analyst promotion does — by promotion,
      // with its intent — so the forensic / super-timeline boundary is kept literally.
      if (toPromote.length) {
        if (!options.pipeline) return res.status(501).json({ error: "promotion not configured" });
        await options.pipeline.promoteSuperTimeline(req.params.id, toPromote, {
          importedAt: new Date().toISOString(),
          intent: "remediation-check",
          note: `attached as remediation evidence for ${boundary.id}`,
        });
        await ctx.markConclusionsOutOfDate(req.params.id, "rows attached as remediation evidence"); // #1923, #1599
      }
      const out = await s.attach(req.params.id, boundary.id, ids);
      if (out === "full")
        return res
          .status(400)
          .json({ error: "this boundary already holds the maximum number of evidence rows" });
      if (!out) return res.status(404).json({ error: "boundary not found" });
      return res
        .status(200)
        .json({ boundary: (await withMarks(req.params.id, [out]))[0], promoted: toPromote.length });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}
