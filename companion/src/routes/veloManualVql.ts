/**
 * "Copy as VQL" on a Fleet Collection bundle card, for a companion that cannot reach the Velociraptor
 * server. Neither route calls Velociraptor, and neither needs the case's server set to have one.
 *
 *   GET  /cases/:id/velociraptor/bundles/:bundleId/manual-vql-options   OS, CPU types, password default
 *   POST /cases/:id/velociraptor/bundles/:bundleId/manual-vql           { kind: "hunt" | "collector", … }
 *        → { vql, steps, notes, buildId?, password? }
 *
 * A collector gets a build record (state "ready", manual) so the returned zip opens with its random
 * password and keeps its bundle link on import. The random password is in this reply ONCE, as for a
 * connected build. A hunt records nothing but an activity entry: the companion cannot follow it.
 */
import type { Express, Request, Response } from "express";
import type { RouteContext } from "./context.js";
import { requestAuthentication } from "../auth/types.js";
import { logActivity } from "../analysis/activityLog.js";
import { bundleOsLabel, scopeBundleToOs } from "../analysis/bundleOs.js";
import { resolveCollectorSettings } from "../analysis/bundleCollectorSettings.js";
import type { CollectorBuildStore } from "../analysis/collectorBuildStore.js";
import { collectorArchChoices } from "../integrations/velociraptor/collectorSpec.js";
import { HuntSpecError } from "../integrations/velociraptor/huntSpec.js";
import { CollectorRequestError } from "./veloCollectorBuild.js";
import { manualCollector, manualHuntAnswer } from "./veloManualVqlPlan.js";

export function registerVeloManualVqlRoutes(
  app: Express,
  ctx: RouteContext,
  builds: CollectorBuildStore,
): void {
  const loadBundle = async (req: Request, res: Response) => {
    const store = ctx.options.artifactBundleStore;
    if (!store) return void res.status(501).json({ error: "bundle store not configured" });
    if (!(await ctx.store.caseExists(req.params.id)))
      return void res.status(404).json({ error: `case ${req.params.id} not found` });
    const bundle = scopeBundleToOs(await store.get(req.params.bundleId).catch(() => null));
    if (!bundle) return void res.status(404).json({ error: "bundle not found" });
    if (!bundle.artifacts.length) return void res.status(400).json({ error: "bundle has no artifacts" });
    return bundle;
  };

  app.get("/cases/:id/velociraptor/bundles/:bundleId/manual-vql-options", async (req, res) => {
    const bundle = await loadBundle(req, res);
    if (!bundle) return;
    return res.status(200).json({
      ...(bundle.os ? { os: bundle.os, osLabel: bundleOsLabel(bundle.os) } : {}),
      arches: bundle.os ? collectorArchChoices(bundle.os).map(({ arch, label }) => ({ arch, label })) : [],
      encryption: resolveCollectorSettings(bundle.collector).encryption,
      superTimelineOnly: bundle.superTimelineOnly === true,
    });
  });

  app.post("/cases/:id/velociraptor/bundles/:bundleId/manual-vql", async (req: Request, res: Response) => {
    const bundle = await loadBundle(req, res);
    if (!bundle) return;
    const caseId = req.params.id;
    const body = (req.body ?? {}) as Record<string, unknown>;
    // Awaited: logActivity never rejects, and the entry is there when the reply arrives.
    const activity = (detail: string) =>
      logActivity(ctx.options.activityLogStore, ctx.options.onActivity, caseId, {
        category: "hunt",
        action: "copy-bundle-vql",
        detail,
      });
    try {
      if (body.kind === "hunt") {
        const answer = manualHuntAnswer(bundle, body);
        await activity(`copied bundle "${bundle.name}" as hunt VQL (${bundle.artifacts.length} artifact(s))`);
        return res.status(200).json(answer);
      }
      if (body.kind !== "collector")
        return res.status(400).json({ error: 'kind must be "hunt" or "collector"' });
      const set = ctx.serverClients.forCase(caseId);
      const made = manualCollector(bundle, body, {
        createdBy: requestAuthentication(req)?.identity.displayName ?? "analyst",
        serverSetId: set.ok ? set.servers.setId : "",
      });
      await builds.create(caseId, made.build, made.password);
      await activity(
        `copied bundle "${bundle.name}" as offline collector VQL (build ${made.build.buildId.slice(0, 8)})`,
      );
      return res.status(200).json({
        ...made.answer,
        buildId: made.build.buildId,
        ...(made.password ? { password: made.password } : {}),
      });
    } catch (e) {
      const status = e instanceof CollectorRequestError ? e.status : e instanceof HuntSpecError ? 400 : 500;
      ctx.serverLogger.info(`[velociraptor] copy as VQL refused for case ${caseId}: ${(e as Error).message}`);
      return res.status(status).json({ error: (e as Error).message });
    }
  });
}
