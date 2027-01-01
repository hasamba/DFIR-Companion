import type { Express, Request, Response } from "express";
import { recommendNextActions, type CoachRecommendation } from "../analysis/coach.js";
import { countEnrichableWork } from "../enrichment/enrichService.js";
import { internalNameCheck } from "../enrichment/internalName.js";
import { loadCaseOpenState } from "./caseOpenState.js";
import type { RouteContext } from "./context.js";

/**
 * Next-action coach routes (issue #271): a deterministic, AI-free endpoint that recommends the
 * highest-value next investigation action based on the current case state.
 */
export function registerCoachRoutes(app: Express, ctx: RouteContext): void {
  const { options, store } = ctx;

  // Load the case and rank it. Two of the signals can't be read off InvestigationState, and both are
  // taken from the subsystem that OWNS them so the card can't recommend something the app wouldn't
  // actually do:
  //   - pendingEnrichmentIocs — the enrichment engine's own candidate filter, over the providers
  //     ENABLED for this case. An IOC type no provider supports, or a case with enrichment off,
  //     therefore counts as zero work instead of pinning a no-op "Run enrichment" card at the top.
  //   - playbookTasks — where next-step progress lives: the SAVED playbook, as the panel shows it, so
  //     the count reflects what the analyst has actually worked through. Never rebuilt here (#3494);
  //     a case that has never had a playbook saved derives once.
  // The case itself is the shared, revision-keyed case-open state (#3509, caseOpenState.ts): the same
  // full load the case-open panels use, so a refresh on an open case loads nothing. Read-only.
  async function rank(caseId: string, res: Response): Promise<CoachRecommendation[]> {
    const state = await loadCaseOpenState(ctx, caseId, res);
    const [providers, playbookTasks] = await Promise.all([
      ctx.enabledProvidersFor(caseId),
      ctx.readPlaybook(caseId),
    ]);
    return recommendNextActions(state, {
      pendingEnrichmentIocs: countEnrichableWork(
        state.iocs,
        providers,
        internalNameCheck(state.forensicTimeline.map((e) => e.asset ?? "")),
      ),
      playbookTasks,
    });
  }

  // Return a ranked list of next-action recommendations for the case. The dashboard sidebar shows
  // the first (highest priority) item and can expand to show the rest.
  app.get("/cases/:id/coach/next-actions", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    const caseId = req.params.id;
    try {
      // StateStore.load answers a missing case with emptyState, so without this the route would 200
      // with "Import evidence" for any id at all (every sibling read route 404s instead), and
      // readPlaybook's first-read derive would persist a playbook under the nonexistent case.
      if (!(await store.caseExists(caseId))) {
        return res.status(404).json({ error: `case ${caseId} does not exist` });
      }
      const recommendations = await rank(caseId, res);
      return res.status(200).json({ caseId, recommendations });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Lightweight alias returning only the top recommendation for the sidebar card.
  app.get("/cases/:id/coach/next-action", async (req: Request, res: Response) => {
    if (!options.stateStore) return res.status(501).json({ error: "state store not configured" });
    const caseId = req.params.id;
    try {
      if (!(await store.caseExists(caseId))) {
        return res.status(404).json({ error: `case ${caseId} does not exist` });
      }
      const recommendations = await rank(caseId, res);
      const top = recommendations[0] ?? null;
      return res.status(200).json({ caseId, recommendation: top, total: recommendations.length });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}

export type { CoachRecommendation };
