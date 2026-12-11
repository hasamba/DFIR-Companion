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
 *   GET    /cases/:id/velociraptor/collector-builds/:buildId/download   the collector program / package
 *   GET    /cases/:id/velociraptor/collector-builds/:buildId/program    a package's Velociraptor program (#3377)
 *   (Copy as VQL — manual-vql-options / manual-vql — lives in veloManualVql.ts and shares this build store.)
 *
 * The auto password is in the POST response ONCE. No other route returns it, so a reload never shows
 * it again; the import of the returned zip reads it through listCollectorBuildSecrets().
 */
import type { Express, Request, Response } from "express";
import type { RouteContext } from "./context.js";
import { caseVelo, resolveSetVelo } from "./veloServers.js";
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
import { registerCollectorDownloadRoutes } from "./veloCollectorDownload.js";
import { registerVeloManualVqlRoutes } from "./veloManualVql.js";
import { packageRunView } from "./veloCollectorPackage.js";
import { prepareUpstreamRun, UpstreamPrepareError } from "./veloBundleUpstream.js";
import type { ArtifactBundle } from "../analysis/artifactBundleStore.js";
import type { VelociraptorClient } from "../integrations/velociraptor/velociraptorApi.js";
import { GENERIC_COLLECTOR_OS } from "../integrations/velociraptor/collectorProgram.js";

const NO_GENERIC_FOR_MAC =
  "This Velociraptor server's Server.Utils.CreateCollector does not offer the Generic collector, which is the only collector that runs on macOS";
import { isSameServer, SERVER_CHANGED_ERROR } from "../integrations/velociraptor/collectorServerIdentity.js";
import { CollectorRequestError, NO_OS_REASON, startCollectorBuild } from "./veloCollectorBuild.js";
import { driveBuild, resumeFinalizing } from "./veloCollectorJob.js";

/**
 * What the status routes return: the record minus nothing secret (records hold no password). A
 * finalizing build (verified and recorded before it reads ready) shows as still building.
 */
function view(b: CollectorBuild) {
  const { flowId: _flow, uploadPath: _path, recorded: _rec, serverIdentity: _id, program, ...base } = b;
  const run = packageRunView(b); // #3377: a ready package's run command, with the downloaded names
  const rest = {
    ...base,
    ...(program
      ? {
          program: {
            fileName: program.fileName,
            size: program.size,
            sha256: program.sha256,
            ...(program.version ? { version: program.version } : {}),
          },
        }
      : {}),
    ...(run ? { run } : {}),
  };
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
    // macOS builds Generic (#3377), so its CPU types depend on the server offering Generic, not
    // MacOS/MacOSArm. A definition with no OS choice list (older servers) offers every CPU type.
    const osChoices = serverOsChoices(def);
    const macGeneric = bundle.os === "macos";
    if (macGeneric && osChoices?.length && !osChoices.includes(GENERIC_COLLECTOR_OS))
      return res.status(200).json({ ...base, arches: [], blocked: NO_GENERIC_FOR_MAC });
    const arches = collectorArchChoices(bundle.os, macGeneric ? undefined : osChoices).map(
      ({ arch, label }) => ({ arch, label }),
    );
    return res.status(200).json({ ...base, arches });
  });

  // LTH Linux: the collector is built from the server's artifacts, so bring them up to date first.
  const withUpstream = async (bundle: ArtifactBundle | null, vc: { client: VelociraptorClient }) => {
    if (!bundle?.upstream) return bundle;
    const log = (s: string) => ctx.serverLogger.info(s);
    try {
      const run = await prepareUpstreamRun(bundle, vc.client, { logLine: log });
      return { ...bundle, artifacts: run.artifacts };
    } catch (e) {
      throw e instanceof UpstreamPrepareError ? new CollectorServerError(e.message) : e;
    }
  };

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
        await withUpstream(await store.get(req.params.bundleId), vc),
        vc,
      );
      void driveBuild(
        { ctx, builds, velo: () => setVelo(started.build), fallbackEnv: started.fallbackEnv },
        caseId,
        started.build.buildId,
      );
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
    // The flow the LOCKED update saw: a Generic rebuild may have swapped in a new one since the first
    // read, and cancelling the old one would leave the new flow running under a "cancelled" record.
    if (velo && after.flowId)
      await cancelCollectorFlow(velo, after.flowId).catch((e: Error) => (serverError = e.message));
    return res.status(200).json({ ...view(after), ...(serverError ? { serverError } : {}) });
  });

  registerCollectorDownloadRoutes(app, ctx, builds, setVelo);
  registerVeloManualVqlRoutes(app, ctx, builds); // Copy as VQL: no server needed, same build store
}
