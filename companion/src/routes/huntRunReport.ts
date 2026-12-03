// The analyst's "Ran it" control on a hunt card (#3222).
//
//   POST /cases/:id/hunt-outcomes/report — { query, outcome, language?, title?, source?,
//                                            mitreTechniques?, coverage?, relatedHypothesisId? }
//
// Records a hunt the analyst ran outside the Companion (a SIEM, the Velociraptor GUI) in the same
// hunt-outcome ledger an in-app deploy writes, keyed by the query's fingerprint: "found something",
// "found nothing" (a miss — counts toward exhausting a hypothesis) or "could not run". The same helper
// records a Run in Falcon completion (routes/crowdstrikeSiemSearch.ts). It never writes Watson's
// launch index: a report has no host scope and a correction could not take a key back. It does write
// the case's uncapped reported-run set (#3309), which only the suggestion exclusion reads.
// A closed or archived case is refused by the case-write guard (deny by default) before this runs.

import type { Express, Request, Response } from "express";
import { logActivity } from "../analysis/activityLog.js";
import { HUNT_OUTCOME_MAX_DEFAULT, type HuntOutcome } from "../analysis/huntOutcomes.js";
import {
  hasInAppDeploy,
  parseHuntReportBody,
  recordHuntRun,
  type HuntRunInput,
} from "../analysis/huntRunReport.js";
import { HuntReportedRunStore, reportedKeysOf, reportedRunKey } from "../analysis/huntReportedRunStore.js";
import { requestAuthentication } from "../auth/types.js";
import { HUNT_LANGUAGES } from "../analysis/huntLanguage.js";
import type { RouteContext } from "./context.js";

const OUTCOME_WORDS: Record<HuntRunInput["outcome"], string> = {
  found: "found something",
  nothing: "found nothing",
  "not-run": "could not run",
  ran: "ran (outcome not marked)",
};

/** Thrown inside the serialized update when the VQL already has an in-app deploy row. */
export class InAppDeployExists extends Error {}

/**
 * #3309: add the run to the case's uncapped reported-run set, so it stays out of suggestions after the
 * capped ledger drops its row. Runs inside the ledger's serialized update — after the in-app conflict
 * check (a refused report adds nothing) and before the ledger saves (a crash in between over-excludes,
 * never re-proposes). A write error is logged and the report still lands: the ledger holds the row.
 */
async function rememberReportedRun(
  ctx: RouteContext,
  caseId: string,
  input: HuntRunInput,
  ledger: readonly HuntOutcome[],
): Promise<void> {
  try {
    // The ledger's reported rows ride along, so a key an earlier failed write missed is repaired.
    const keys = [reportedRunKey(input.language, input.query), ...reportedKeysOf(ledger)];
    await new HuntReportedRunStore(ctx.store).add(caseId, keys);
  } catch (err) {
    ctx.serverLogger.warn(`[hunt-outcomes] could not remember the reported run: ${(err as Error).message}`);
  }
}

/**
 * Write one run into the ledger (serialized per case), log it and refresh the Hunting Profile. An
 * analyst report on a VQL that has an in-app deploy row throws InAppDeployExists — checked inside the
 * same serialized step as the write, so a deploy landing in between cannot slip past it.
 */
export async function recordAnalystHuntRun(
  ctx: RouteContext,
  caseId: string,
  input: HuntRunInput,
  actor = "analyst",
): Promise<boolean> {
  const { options } = ctx;
  if (!options.huntOutcomeStore) return false;
  const max = Number(process.env.DFIR_HUNT_OUTCOME_MAX) || HUNT_OUTCOME_MAX_DEFAULT;
  await options.huntOutcomeStore.update(caseId, async (cur) => {
    if (input.via === "report" && hasInAppDeploy(cur, input.language, input.query))
      throw new InAppDeployExists();
    await rememberReportedRun(ctx, caseId, input, cur);
    return recordHuntRun(cur, input, max);
  });
  options.onVeloHunt?.(caseId);
  await logActivity(options.activityLogStore, options.onActivity, caseId, {
    actor,
    category: "hunt",
    action: input.via === "falcon-run" ? "hunt-outcome.falcon" : "hunt-outcome.report",
    detail: `"${input.title}" (${input.language}): ${OUTCOME_WORDS[input.outcome]}`,
    targetType: "hunt",
  });
  return true;
}

export function registerHuntRunReportRoute(app: Express, ctx: RouteContext): void {
  app.post("/cases/:id/hunt-outcomes/report", async (req: Request, res: Response) => {
    const caseId = req.params.id;
    if (!ctx.options.huntOutcomeStore)
      return res.status(501).json({ error: "hunt outcomes are not configured" });
    if ((await ctx.store.getCaseMeta(caseId).catch(() => null)) === null)
      return res.status(404).json({ error: "case not found" });
    const parsed = parseHuntReportBody(req.body, HUNT_LANGUAGES);
    if (!parsed.ok) return res.status(400).json({ error: parsed.error });
    const { input } = parsed;
    try {
      const actor = requestAuthentication(req)?.identity.displayName ?? "analyst";
      await recordAnalystHuntRun(
        ctx,
        caseId,
        { ...input, via: "report", at: new Date().toISOString() },
        actor,
      );
      return res.status(200).json({ recorded: { outcome: input.outcome, language: input.language } });
    } catch (err) {
      // An in-app deploy's outcome comes from collecting its results; a second, reported row would
      // count the same run twice against a hypothesis.
      if (err instanceof InAppDeployExists)
        return res.status(409).json({
          error:
            "This query was deployed from the Companion, so its outcome comes from collecting its results — use Collect in the Hunting Profile.",
        });
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}
