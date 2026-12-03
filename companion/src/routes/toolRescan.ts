import type { Express, Request, Response } from "express";
import type { RouteContext } from "./context.js";
import { admitIngest, CaseArchivingError } from "../analysis/caseIngestAdmission.js";
import type { ToolConfig } from "../integrations/tools/toolConfig.js";
import { rescanSupported } from "../integrations/tools/toolOutputDelta.js";
import { ToolRunLedger, type ToolRunEntry } from "../integrations/tools/toolRunLedger.js";
import { frozenCaseRefusal } from "./importCaseGuard.js";

/**
 * The rule-update re-scan offer (#3175).
 *
 *   GET  /cases/:id/tools/:toolId/rescan — may the dashboard offer it, how many files it would
 *        re-scan, and the last/current job for this case and tool. Reads only.
 *   POST /cases/:id/tools/:toolId/rescan — start it in the background (202). The job holds the case's
 *        ingest admission until it ends, so an archive cannot start under it.
 *
 * Off when DFIR_TOOL_RULE_UPDATE_RESCAN is off or in the public demo (where the write gate refuses the
 * POST before it gets here anyway). Only files the tool scanned since this feature shipped are known —
 * see integrations/tools/toolRunLedger.ts.
 */

/** The job runner (composition/ruleUpdateRescan.ts), seen through the little this route needs. */
export interface RescanService {
  status(caseId: string, toolId: string): object | null;
  isRunning(caseId: string, toolId: string): boolean;
  start(caseId: string, cfg: ToolConfig, entries: ToolRunEntry[], release: () => void): object;
}

const OFF_VALUES = new Set(["off", "0", "false", "no"]);

/** The Settings → Tools toggle, read live (POST /tools/reconnect reloads DFIR_TOOL_*). Default on. */
export function ruleUpdateRescanEnabled(env: NodeJS.ProcessEnv, demoMode: boolean | undefined): boolean {
  if (demoMode) return false;
  return !OFF_VALUES.has((env.DFIR_TOOL_RULE_UPDATE_RESCAN ?? "").trim().toLowerCase());
}

export function registerToolRescanRoutes(app: Express, ctx: RouteContext, rescan: RescanService): void {
  const { store, options } = ctx;
  const ledger = new ToolRunLedger(store);

  app.get("/cases/:id/tools/:toolId/rescan", async (req: Request, res: Response) => {
    const { id: caseId, toolId } = req.params;
    if (!(await store.caseExists(caseId)))
      return res.status(404).json({ error: `case ${caseId} does not exist` });
    const supported = rescanSupported(toolId);
    const files = supported ? (await ledger.list(caseId, toolId)).length : 0;
    return res.status(200).json({
      enabled: ruleUpdateRescanEnabled(process.env, options.demoMode),
      supported,
      configured: !!ctx.liveToolConfigs()().get(toolId),
      files,
      job: rescan.status(caseId, toolId),
    });
  });

  app.post("/cases/:id/tools/:toolId/rescan", async (req: Request, res: Response) => {
    const { id: caseId, toolId } = req.params;
    if (!ruleUpdateRescanEnabled(process.env, options.demoMode))
      return res.status(403).json({ error: "rule-update re-scans are turned off (Settings → Tools)" });
    if (!rescanSupported(toolId))
      return res.status(400).json({ error: `a rule-update re-scan does not support "${toolId}"` });
    if (!options.toolRunner) return res.status(501).json({ error: "external tools not configured" });
    // The case must exist BEFORE anything is spawned (#211).
    if (!(await store.caseExists(caseId)))
      return res.status(404).json({ error: `case ${caseId} does not exist` });
    const frozen = await frozenCaseRefusal(store, caseId, "re-scanning its evidence");
    if (frozen) return res.status(423).json({ error: frozen });
    const cfg = ctx.liveToolConfigs()().get(toolId);
    if (!cfg) return res.status(400).json({ error: `tool "${toolId}" is not configured` });
    if (rescan.isRunning(caseId, toolId))
      return res.status(409).json({ error: `a ${toolId} re-scan of this case is already running` });
    const entries = await ledger.list(caseId, toolId);
    if (!entries.length)
      return res
        .status(400)
        .json({ error: `no file in this case was scanned with ${toolId} that can be re-scanned` });
    let release: () => void;
    try {
      release = admitIngest(store.casesRoot, caseId);
    } catch (err) {
      if (err instanceof CaseArchivingError) return res.status(409).json({ error: err.message });
      throw err;
    }
    const job = rescan.start(caseId, cfg, entries, release);
    return res.status(202).json({ started: true, files: entries.length, job });
  });
}
