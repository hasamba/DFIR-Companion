import type { Express, Request, Response } from "express";
import type { RouteContext } from "./context.js";
import { fetchIrisCase } from "../integrations/iris/irisImportFetch.js";
import { commitDedicatedImport, persistImportEvidence } from "./importCommit.js";
import { routeSettleDeps } from "./routeSettleDeps.js";

/**
 * POST /cases/:id/iris-import — pull an EXISTING DFIR-IRIS case into this Companion case (issue #88),
 * the reverse of the push. The IRIS case's assets/IOCs/timeline (by IRIS case id or exact name) are
 * saved as the import's evidence file, then mapped DETERMINISTICALLY (no AI call).
 *
 * The route called the importer directly until #4379, so its rows were never tagged and its Info rows
 * stayed in the forensic timeline. It now commits like every dedicated import (routes/importCommit.ts).
 */
export function registerIrisImportRoute(app: Express, ctx: RouteContext): void {
  const { store, options } = ctx;

  app.post("/cases/:id/iris-import", async (req: Request, res: Response) => {
    const caseId = req.params.id;
    const resolved = ctx.serverClients.forCase(caseId);
    if (!resolved.ok) return res.status(resolved.status).json({ error: resolved.error });
    const irisClient = resolved.servers.iris;
    if (!irisClient)
      return res.status(501).json({ error: "DFIR-IRIS not configured (add IRIS to this case's server set)" });
    if (!options.pipeline) return res.status(501).json({ error: "AI pipeline not configured" });
    const pipeline = options.pipeline;
    const irisCaseId = Number(req.body?.irisCaseId);
    const irisCaseName = typeof req.body?.irisCaseName === "string" ? req.body.irisCaseName.trim() : "";
    if (!Number.isFinite(irisCaseId) && !irisCaseName) {
      return res.status(400).json({ error: "irisCaseId or irisCaseName is required" });
    }

    try {
      const data = await fetchIrisCase(irisClient, {
        irisCaseId: Number.isFinite(irisCaseId) ? irisCaseId : undefined,
        caseName: irisCaseName || undefined,
      });
      if (data.assets.length === 0 && data.iocs.length === 0 && data.timeline.length === 0) {
        return res
          .status(400)
          .json({ error: "the IRIS case has no assets, IOCs or timeline events to import" });
      }

      const text = JSON.stringify(data, null, 2);
      const irisCase = `DFIR-IRIS case ${data.caseName ?? `#${data.irisCaseId}`}`;
      const { seq, storedName, importedAt } = await persistImportEvidence(store, caseId, {
        text,
        originalName: `${(data.caseName || `iris-case-${data.irisCaseId}`).slice(0, 60)}.json`,
        custodyName: irisCase,
        fallbackName: "iris-case.json",
        rows: data.timeline.length + data.assets.length,
      });

      res.status(202).json({
        accepted: true,
        file: storedName,
        irisCaseId: data.irisCaseId,
        caseName: data.caseName,
        timeline: data.timeline.length,
        assets: data.assets.length,
        iocs: data.iocs.length,
      });

      options.onAiStatus?.(caseId, {
        status: "analyzing",
        phase: "extracting",
        at: importedAt,
        detail: `importing ${irisCase}`,
      });
      commitDedicatedImport(ctx, routeSettleDeps(ctx), {
        caseId,
        kind: "iris",
        storedName,
        importedAt,
        linesIn: text.split("\n").length,
        path: "deterministic",
        run: (withDebug) =>
          pipeline.importIris(caseId, data, {
            label: storedName,
            ...withDebug,
            idPrefix: `iris${seq}`,
            importedAt,
          }),
      });
      return;
    } catch (err) {
      ctx.serverLogger.info(`[iris] ${caseId} import ERROR: ${(err as Error).message}`);
      return res.status(502).json({ error: (err as Error).message });
    }
  });
}
