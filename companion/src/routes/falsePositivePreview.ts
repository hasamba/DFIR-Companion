import type { Express, Request, Response } from "express";
import { FalsePositiveStore } from "../analysis/falsePositive.js";
import { planFalsePositiveCascade, prospectiveMarkers } from "../analysis/fpCascadePlan.js";
import { buildBatchMarkers } from "./falsePositiveInput.js";
import type { RouteContext } from "./context.js";

/**
 * What a false-positive mark would change, before it is saved (#3233).
 *   - POST /cases/:id/false-positive/preview  body: the /false-positive/batch body ({ items, reason?,
 *     note? }); one item for a single mark, many for a bulk mark — one combined preview either way.
 *     → { stateUpdatedAt, items, affected: { questions, nextSteps, hypotheses, alsoReview } }
 *
 * A sibling route, not a flag on the mark route, so a dropped flag can never save. It WRITES NOTHING:
 * no marker, no pattern stamp, no whitelist, no learned pattern, no activity entry, no state or
 * hypothesis save, no out-of-date mark. Markers are read with peek() so a legacy case's one-time marker
 * migration is not run here. It runs the same planFalsePositiveCascade the mark route's cascade runs, on
 * the marker set the save would hold, so both name the same items for the same case state.
 */
export function registerFalsePositivePreviewRoutes(app: Express, ctx: RouteContext): void {
  const { store, options } = ctx;
  const falsePositives = new FalsePositiveStore(store);

  app.post("/cases/:id/false-positive/preview", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    try {
      const caseId = req.params.id;
      const built = buildBatchMarkers(req.body);
      if (!built.length)
        return res.status(400).json({ error: "at least one valid item (with a ref) is required" });
      const [current, state, hypotheses] = await Promise.all([
        falsePositives.peek(caseId),
        options.stateStore.loadOverview(caseId),
        options.hypothesisStore ? options.hypothesisStore.load(caseId) : Promise.resolve([]),
      ]);
      const plan = planFalsePositiveCascade(state, prospectiveMarkers(current, built), {
        hypotheses,
        priorMarkers: current,
      });
      return res
        .status(200)
        .json({ stateUpdatedAt: state.updatedAt, items: built.length, affected: plan.affected });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}
