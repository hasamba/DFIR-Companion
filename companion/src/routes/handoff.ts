import type { Express, Request, Response } from "express";
import { clientGone } from "../http/requestAbort.js";
import { buildHandoffBrief } from "../analysis/handoffBrief.js";
import { FalsePositiveStore } from "../analysis/falsePositive.js";
import { renderHandoffMarkdown } from "../reports/handoffMarkdown.js";
import type { RouteContext } from "./context.js";

/**
 * The shift-handoff brief (#1406): what the case holds, what is open, what to check next, and the
 * outgoing analyst's own note — derived on every call from the case's state and its side stores.
 *   - GET /cases/:id/handoff → { brief, markdown }
 *
 * The note itself is a notebook entry of type `handoff`, written through the existing
 * POST /cases/:id/notebook; nothing here writes. Side stores that are not configured are simply
 * absent from the brief (owners, hypotheses, last import), never an error.
 */
export function registerHandoffRoutes(app: Express, ctx: RouteContext): void {
  const { options, store } = ctx;
  const falsePositives = new FalsePositiveStore(store); // #3233 recent dismissals (stateless, disk-backed)
  app.get("/cases/:id/handoff", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    try {
      const caseId = req.params.id;
      // Overview load (#2127): the brief must not read the forensic timeline, which this load leaves
      // empty. It does count IOCs, so the IOC-less overview is not an option here.
      const [state, notebook, hypotheses, workflow, importMeta, markers] = await Promise.all([
        options.stateStore.loadOverview(caseId),
        options.notebookStore?.load(caseId),
        options.hypothesisStore?.load(caseId),
        options.findingWorkflowStore?.load(caseId),
        options.importMetaStore?.load(caseId),
        falsePositives.peek(caseId), // a read: never the legacy marker migration's write
      ]);
      if (clientGone(res)) return; // #2121
      const brief = buildHandoffBrief(state, {
        ...(notebook ? { notebook } : {}),
        ...(hypotheses ? { hypotheses } : {}),
        ...(workflow ? { workflow } : {}),
        ...(importMeta ? { importMeta } : {}),
        falsePositives: markers,
      });
      return res.status(200).json({ brief, markdown: renderHandoffMarkdown(brief) });
    } catch (err) {
      return clientGone(res) ? undefined : res.status(500).json({ error: (err as Error).message });
    }
  });
}
