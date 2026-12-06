/**
 * Offline collector from a bundle (#3336). Case-scoped, so the frozen-case gate refuses a build on a
 * closed case with 423 like Run; the download is a GET, so it refuses itself. A cancel is allowed on a
 * closed case (#3357, like hunt cancel): it stops the server build and changes only the build's state.
 *
 *   GET    /cases/:id/velociraptor/bundles/:bundleId/collector-options   CPU types the server offers + notes
 *   POST   /cases/:id/velociraptor/bundles/:bundleId/collector          { arch, timeScope?, encryption?, password? } → 202 { buildId, password? }
 *   GET    /cases/:id/velociraptor/collector-builds                     this case's builds (no passwords)
 *   GET    /cases/:id/velociraptor/collector-builds/:buildId            { state, fileName?, size?, sha256?, error? }
 *   DELETE /cases/:id/velociraptor/collector-builds/:buildId            cancel (cancels the server flow)
 *   GET    /cases/:id/velociraptor/collector-builds/:buildId/download   the collector program
 *
 * The auto password is in the POST response ONCE. No other route returns it, so a reload never shows
 * it again; the import of the returned zip reads it through listCollectorBuildSecrets().
 */
import { createReadStream } from "node:fs";
import { rm } from "node:fs/promises";
import { join } from "node:path";
import type { Express, Request, Response } from "express";
import type { RouteContext } from "./context.js";
import { caseVelo, resolveSetVelo } from "./veloServers.js";
import { CaseFrozenWhileWaitingError, frozenCaseRefusal, runUnfrozenExclusive } from "./importCaseGuard.js";
import { logActivity } from "../analysis/activityLog.js";
import { bundleOsLabel, scopeBundleToOs } from "../analysis/bundleOs.js";
import { resolveCollectorSettings } from "../analysis/bundleCollectorSettings.js";
import {
  CollectorBuildStore,
  registerCollectorBuildStore,
  type CollectorBuild,
} from "../analysis/collectorBuildStore.js";
import {
  CollectorServerError,
  collectorArchChoices,
  requiredParamsProblem,
  serverOsChoices,
} from "../integrations/velociraptor/collectorSpec.js";
import {
  cancelCollectorFlow,
  readCollectorDefinition,
  veloTransportFailure,
  type CollectorVelo,
} from "../integrations/velociraptor/collectorServer.js";
import { downloadVerified } from "./veloCollectorDownload.js";
import { isSameServer, SERVER_CHANGED_ERROR } from "../integrations/velociraptor/collectorServerIdentity.js";
import { CollectorRequestError, NO_OS_REASON, startCollectorBuild } from "./veloCollectorBuild.js";
import { driveBuild, resumeFinalizing } from "./veloCollectorJob.js";

/**
 * What the status routes return: the record minus nothing secret (records hold no password). A
 * finalizing build (verified and recorded before it reads ready) shows as still building.
 */
function view(b: CollectorBuild) {
  const { flowId: _flow, uploadPath: _path, recorded: _rec, serverIdentity: _id, ...rest } = b;
  return b.state === "finalizing" ? { ...rest, state: "building" as const, finalizing: true } : rest;
}

export function registerVeloCollectorRoutes(app: Express, ctx: RouteContext): void {
  const builds = new CollectorBuildStore(ctx.store);
  registerCollectorBuildStore(builds); // the zip import asks it for this case's build passwords
  const bundles = () => ctx.options.artifactBundleStore;
  const setVelo = (b: CollectorBuild): CollectorVelo | undefined => {
    const r = resolveSetVelo(ctx, b.serverSetId);
    return r.ok ? r.vc.client : undefined;
  };

  app.get("/cases/:id/velociraptor/bundles/:bundleId/collector-options", async (req, res) => {
    const store = bundles();
    if (!store) return res.status(501).json({ error: "bundle store not configured" });
    const bundle = scopeBundleToOs(await store.get(req.params.bundleId).catch(() => null));
    if (!bundle) return res.status(404).json({ error: "bundle not found" });
    const settings = resolveCollectorSettings(bundle.collector);
    const notes = {
      filtersNotApplied: Object.keys(bundle.filters ?? {}),
      osExcludedCount: bundle.osExcludedArtifacts.length,
      encryption: settings.encryption,
    };
    if (!bundle.os) return res.status(200).json({ ...notes, blocked: NO_OS_REASON, arches: [] });
    const vc = caseVelo(ctx, req.params.id, res);
    if (!vc) return;
    const base = { ...notes, os: bundle.os, osLabel: bundleOsLabel(bundle.os) };
    let def: Awaited<ReturnType<typeof readCollectorDefinition>>;
    try {
      def = await readCollectorDefinition(vc.client);
    } catch (e) {
      // #3376: no fallback CPU list when the definition could not be read — a down server is said so.
      const unreachable = veloTransportFailure(e);
      return res.status(200).json({
        ...base,
        arches: [],
        blocked: unreachable ?? (e as Error).message,
        ...(unreachable ? { serverUnreachable: true } : {}),
      });
    }
    const problem = requiredParamsProblem(def);
    if (problem) return res.status(200).json({ ...base, arches: [], blocked: problem });
    // A definition with no OS choice list (older servers) still offers every CPU type.
    const arches = collectorArchChoices(bundle.os, serverOsChoices(def)).map(({ arch, label }) => ({
      arch,
      label,
    }));
    return res.status(200).json({ ...base, arches });
  });

  app.post("/cases/:id/velociraptor/bundles/:bundleId/collector", async (req: Request, res: Response) => {
    const store = bundles();
    if (!store) return res.status(501).json({ error: "bundle store not configured" });
    const caseId = req.params.id;
    const vc = caseVelo(ctx, caseId, res);
    if (!vc) return;
    try {
      const started = await startCollectorBuild(
        builds,
        req,
        caseId,
        await store.get(req.params.bundleId),
        vc,
      );
      void driveBuild({ ctx, builds, velo: () => setVelo(started.build) }, caseId, started.build.buildId);
      return res.status(202).json({
        buildId: started.build.buildId,
        state: started.build.state,
        ...(started.password ? { password: started.password } : {}),
        unknownArtifacts: started.unknownArtifacts,
        filtersNotApplied: started.build.filtersNotApplied,
        osExcludedArtifacts: started.build.osExcludedArtifacts,
      });
    } catch (e) {
      const status =
        e instanceof CollectorRequestError ? e.status : e instanceof CollectorServerError ? 502 : 502;
      ctx.serverLogger.info(
        `[velociraptor] collector build refused for case ${caseId}: ${(e as Error).message}`,
      );
      return res.status(status).json({ error: (e as Error).message });
    }
  });

  // A build a restart left "finalizing" is resumed by the next status read (veloCollectorJob.ts).
  const resume = (caseId: string, list: CollectorBuild[]) =>
    resumeFinalizing({ ctx, builds }, setVelo, caseId, list);

  app.get("/cases/:id/velociraptor/collector-builds", async (req, res) => {
    const list = await builds.list(req.params.id);
    resume(req.params.id, list);
    return res.status(200).json(list.map(view));
  });

  app.get("/cases/:id/velociraptor/collector-builds/:buildId", async (req, res) => {
    const b = await builds.get(req.params.id, req.params.buildId);
    if (!b) return res.status(404).json({ error: "build not found in this case" });
    resume(req.params.id, [b]);
    return res.status(200).json(view(b));
  });

  app.delete("/cases/:id/velociraptor/collector-builds/:buildId", async (req, res) => {
    const caseId = req.params.id;
    const cur = await builds.get(caseId, req.params.buildId);
    if (!cur) return res.status(404).json({ error: "build not found in this case" });
    const velo = setVelo(cur);
    if (cur.state === "building" && velo && !(await isSameServer(velo, cur.serverIdentity))) {
      // Never send a cancel for this flow id to another server: the build cannot be followed any more.
      await builds.update(caseId, cur.buildId, (b) =>
        b.state === "building"
          ? { ...b, state: "failed", error: SERVER_CHANGED_ERROR, finishedAt: new Date().toISOString() }
          : null,
      );
      return res.status(409).json({ error: SERVER_CHANGED_ERROR });
    }
    const after = await builds.update(caseId, cur.buildId, (b) =>
      b.state === "building" ? { ...b, state: "cancelled", finishedAt: new Date().toISOString() } : null,
    );
    if (after?.state === "finalizing")
      return res
        .status(409)
        .json({ error: "the collector is built and being verified; it can no longer be cancelled" });
    if (after?.state !== "cancelled") return res.status(409).json({ error: `the build is ${after?.state}` });
    let serverError: string | undefined;
    if (velo && cur.flowId)
      await cancelCollectorFlow(velo, cur.flowId).catch((e: Error) => (serverError = e.message));
    return res.status(200).json({ ...view(after), ...(serverError ? { serverError } : {}) });
  });

  app.get("/cases/:id/velociraptor/collector-builds/:buildId/download", async (req, res) => {
    const caseId = req.params.id;
    // A download writes an activity line, so it is a write: refused on a frozen case like the rest.
    const frozen = await frozenCaseRefusal(ctx.store, caseId, "downloading a collector");
    if (frozen) return res.status(423).json({ error: frozen });
    const b = await builds.get(caseId, req.params.buildId);
    if (!b) return res.status(404).json({ error: "build not found in this case" });
    if (b.state !== "ready" || !b.flowId || !b.uploadPath || !b.sha256)
      return res.status(409).json({ error: `the build is ${b.state}` });
    const velo = setVelo(b);
    if (!velo) return res.status(501).json({ error: "Velociraptor is no longer configured for this build" });
    // Another server behind the set: refuse, but keep the build ready (its password still opens the
    // collections the collector already made) — pointing the set back at the server serves it again.
    if (!(await isSameServer(velo, b.serverIdentity)))
      return res.status(409).json({ error: SERVER_CHANGED_ERROR });
    const outcome = await downloadVerified(ctx, velo, b);
    const removeStaged = () =>
      outcome.ok ? rm(outcome.dir, { recursive: true, force: true }).catch(() => {}) : Promise.resolve();
    const note = outcome.ok
      ? `downloaded offline collector "${b.fileName}" (SHA-256 ${b.sha256})`
      : `collector "${b.fileName}" download aborted: ${outcome.error}`;
    // The transfer took a while: the case may have closed meanwhile. Re-check it under the case state
    // lock, and record + start the response only while it is still open (#3336).
    try {
      await runUnfrozenExclusive(
        ctx,
        caseId,
        async () => {
          await logActivity(ctx.options.activityLogStore, ctx.options.onActivity, caseId, {
            category: "hunt",
            action: outcome.ok ? "collector-download" : "collector-download-failed",
            detail: note,
          });
          if (!outcome.ok) return;
          res.writeHead(200, {
            "content-type": "application/octet-stream",
            "content-length": String(b.size),
            "content-disposition": `attachment; filename="${String(b.fileName).replace(/["\\\r\n]/g, "_")}"`,
          });
        },
        "downloading a collector",
      );
    } catch (e) {
      await removeStaged();
      if (!(e instanceof CaseFrozenWhileWaitingError)) throw e;
      const closed = await frozenCaseRefusal(ctx.store, caseId, "downloading a collector");
      return res.status(423).json({ error: closed ?? e.message });
    }
    if (!outcome.ok) return res.status(outcome.status).json({ error: outcome.error });
    const cleanup = () => void removeStaged();
    const stream = createReadStream(join(outcome.dir, "collector.bin"));
    stream.on("close", cleanup);
    stream.on("error", () => res.destroy());
    res.on("close", () => stream.destroy()); // a client that hangs up still removes the temp copy
    stream.pipe(res);
  });
}
