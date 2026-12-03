import type { Express, Request, Response } from "express";
import { clientGone } from "../http/requestAbort.js";
import { buildHandoffBrief } from "../analysis/handoffBrief.js";
import { applyFalsePositive, FalsePositiveStore } from "../analysis/falsePositive.js";
import { renderHandoffMarkdown } from "../reports/handoffMarkdown.js";
import type { RouteContext } from "./context.js";
import { handoffContainmentOf } from "../analysis/containment.js";
import { loadContainmentSummary } from "../analysis/containmentLoad.js";
import { containmentSources } from "./containment.js";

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
  const containment = containmentSources(ctx); // #3230 analyst-recorded containment, counts + latest rows
  app.get("/cases/:id/handoff", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    try {
      const caseId = req.params.id;
      // Overview load (#2127): the brief must not read the forensic timeline, which this load leaves
      // empty. It does count IOCs, so the IOC-less overview is not an option here.
      const [state, notebook, hypotheses, workflow, importMeta, markers, contained] = await Promise.all([
        options.stateStore.loadOverview(caseId),
        options.notebookStore?.load(caseId),
        options.hypothesisStore?.load(caseId),
        options.findingWorkflowStore?.load(caseId),
        options.importMetaStore?.load(caseId),
        falsePositives.peek(caseId), // a read: never the legacy marker migration's write
        loadContainmentSummary(containment, caseId), // no state: counts and states, no recurrence read
      ]);
      const containmentInput = handoffContainmentOf(contained);
      if (clientGone(res)) return; // #2121
      // #3233: a finding marked false positive is a dismissal, not open work — the brief counts and lists
      // the findings the rest of the dashboard shows, and the mark appears under "Recent dismissals".
      const brief = buildHandoffBrief(applyFalsePositive(state, markers), {
        ...(notebook ? { notebook } : {}),
        ...(hypotheses ? { hypotheses } : {}),
        ...(workflow ? { workflow } : {}),
        ...(importMeta ? { importMeta } : {}),
        falsePositives: markers,
        ...(containmentInput ? { containment: containmentInput } : {}),
      });
      return res.status(200).json({ brief, markdown: renderHandoffMarkdown(brief) });
    } catch (err) {
      return clientGone(res) ? undefined : res.status(500).json({ error: (err as Error).message });
    }
  });
}
