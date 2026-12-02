import type { Express, Request, Response } from "express";
import { clientGone, requestAbortSignal } from "../http/requestAbort.js";
import { loadDataLeaving } from "../analysis/dataLeavingLoad.js";
import type { RouteContext } from "./context.js";
import { caseOpenState } from "./caseOpenState.js";

// "Data leaving the network" (#3235): how much left, from which host, to where, with the events
// behind each number. Derived on every read, never persisted; no AI. `:id` needs no isValidCaseId
// check: createApp mounts createCaseIdGate() on `/cases/:id`.
export function registerDataLeavingRoutes(app: Express, ctx: RouteContext): void {
  const { options } = ctx;

  app.get("/cases/:id/data-leaving", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "case state not configured" });
    try {
      const signal = requestAbortSignal(res);
      const body = await loadDataLeaving(
        {
          state: caseOpenState(ctx.store, options.stateStore),
          ...(options.superTimelineStore ? { superTimeline: options.superTimelineStore } : {}),
          ...(options.assetOverridesStore ? { assetOverrides: options.assetOverridesStore } : {}),
          ...(options.velociraptorClientStore ? { fleet: options.velociraptorClientStore } : {}),
        },
        req.params.id,
        { signal },
      );
      return clientGone(res) ? undefined : res.status(200).json(body); // #2121
    } catch (err) {
      return clientGone(res) ? undefined : res.status(500).json({ error: (err as Error).message });
    }
  });
}
