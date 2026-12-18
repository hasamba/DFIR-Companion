import type { Express, Request, Response } from "express";
import { normalizeHuntExpirySeconds } from "../integrations/velociraptor/velociraptorApi.js";
import { runInCaseScope } from "../storage/caseIncarnation.js";
import { vqlSizeProblem } from "../analysis/vqlInput.js";
import { unsafeVqlCharProblem } from "../analysis/vqlStatements.js";
import { isValidCaseId } from "../storage/caseStore.js";
import type { RouteContext } from "./context.js";
import { requireBodyCaseUnlocked } from "./bodyCaseLock.js";
import { caseVelo, defaultVelo } from "./veloServers.js";

// The two bare (case-less) VQL routes: run a query, launch a fleet hunt. Split out of
// routes/velociraptor.ts for #832 — they were the only Velociraptor actions that reached the fleet
// without a line in any case's activity log. An optional `caseId` in the body names the case the
// analyst is working in; when it is given, the action is recorded there (what was run, against what,
// how it ended), and the store stamps the authenticated identity in team mode. Without it the
// pre-existing case-less contract holds: the request logger is the only trace.

// How much of the VQL an activity entry keeps. Enough to recognise the query, small enough that a
// compiled Sigma rule (tens of KB) cannot turn the append-only log into a copy of every hunt.
export const VQL_DETAIL_LIMIT = 500;
// The hunt description is analyst-typed and reaches the entry unchanged, so it gets the same cap
// launchHunt() applies to it before it reaches Velociraptor — one request cannot persist a
// megabyte line that every later load of the log must parse.
export const DESCRIPTION_DETAIL_LIMIT = 200;

// #3793: both routes refuse the same input up front — oversized VQL, or VQL holding an invisible or
// text-direction character (US-396) — so a refusal is a 400 with no activity-log line, never a 502
// and an audited "failed" fleet action that never reached the server.
function vqlInputProblem(vql: string): string | null {
  return vqlSizeProblem(vql) ?? unsafeVqlCharProblem(vql);
}

export function clip(text: string, limit: number): string {
  return text.length > limit ? text.slice(0, limit) + "…" : text;
}

export function registerVelociraptorVqlRoutes(app: Express, ctx: RouteContext): void {
  const { options, store } = ctx;
  const logLine = (msg: string): void => ctx.serverLogger.info(msg);
  // A password-locked case named in the body is refused until the caller has unlocked it.
  const unlocked = requireBodyCaseUnlocked(ctx);

  // Resolve the optional caseId. Returns the id to log under ("" when the caller named none), or
  // sends the refusal and returns null. A caseId that is present but unknown is refused BEFORE the
  // query runs: silently dropping the audit line would defeat the point of sending one.
  async function auditCase(req: Request, res: Response): Promise<string | null> {
    const raw = req.body?.caseId;
    if (raw === undefined || raw === null || raw === "") return "";
    const caseId = typeof raw === "string" ? raw.trim() : "";
    if (!caseId || !isValidCaseId(caseId)) {
      res.status(400).json({ error: "caseId must be a valid case id" });
      return null;
    }
    if (!(await store.caseExists(caseId))) {
      res.status(404).json({ error: `case "${caseId}" not found` });
      return null;
    }
    return caseId;
  }

  // Awaited, not fire-and-forget: the response must not leave before the audit line has landed,
  // or a caller that reads the log right after gets a fleet action with no record of it. Appends
  // through the store directly rather than the shared logActivity helper, because that helper
  // swallows a failed append (it is a side channel elsewhere) — here the caller asked for the line,
  // so a failure is returned as a warning the response carries, never as silence.
  async function record(
    caseId: string,
    action: "run-vql" | "launch-hunt",
    detail: string,
    outcome: "success" | "error",
    targetId?: string,
  ): Promise<string | undefined> {
    if (!caseId || !options.activityLogStore) return undefined;
    try {
      await options.activityLogStore.add(caseId, {
        category: "hunt",
        action,
        detail,
        outcome,
        ...(targetId ? { targetType: "hunt", targetId } : {}),
      });
      options.onActivity?.(caseId);
      return undefined;
    } catch (err) {
      const warning = `activity log append failed for case ${caseId}: ${(err as Error).message}`;
      logLine(`[velociraptor] AUDIT NOT WRITTEN — ${warning}`);
      return warning;
    }
  }
  // #1866: these routes carry the case id in the body, outside the /cases/:id gate. The audit line
  // is work of the incarnation that exists when the request arrives, captured before any await.
  const inBodyCase = <T>(req: Request, fn: () => T): T => {
    const bodyCaseId = typeof req.body?.caseId === "string" ? req.body.caseId.trim() : "";
    return runInCaseScope(store.casesRoot, bodyCaseId, fn);
  };
  const withWarning = <T extends object>(body: T, auditWarning?: string): T =>
    auditWarning ? { ...body, auditWarning } : body;

  // Run a VQL query against the case's (or the default set's) Velociraptor server and return the rows.
  // Powers the hunt-pivot modal's "Run in Velociraptor" button. 501 when the set has no Velociraptor. The VQL is
  // analyst-authored (from the generated pivots) — localhost only, opt-in via DFIR_VELOCIRAPTOR_*.
  async function runVql(req: Request, res: Response) {
    const vql = typeof req.body?.vql === "string" ? req.body.vql.trim() : "";
    if (!vql) return res.status(400).json({ error: "vql is required" });
    const inputProblem = vqlInputProblem(vql);
    if (inputProblem) return res.status(400).json({ error: inputProblem });
    const caseId = await auditCase(req, res);
    if (caseId === null) return;
    // The named case's own server set, or the default set for a case-less call. Never a fallback.
    const vc = caseId ? caseVelo(ctx, caseId, res) : defaultVelo(ctx, res);
    if (!vc) return;
    try {
      logLine(`[velociraptor] run query (${vql.length} chars)`);
      const result = await vc.client.run(vql);
      logLine(`[velociraptor] query DONE -> ${result.total} rows${result.truncated ? " (truncated)" : ""}`);
      const auditWarning = await record(
        caseId,
        "run-vql",
        `ran VQL on the server -> ${result.total} row(s)${result.truncated ? " (truncated)" : ""}: ${clip(vql, VQL_DETAIL_LIMIT)}`,
        "success",
      );
      return res.status(200).json(withWarning(result, auditWarning));
    } catch (err) {
      logLine(`[velociraptor] query ERROR: ${(err as Error).message}`);
      const auditWarning = await record(
        caseId,
        "run-vql",
        `VQL failed: ${(err as Error).message} — ${clip(vql, VQL_DETAIL_LIMIT)}`,
        "error",
      );
      return res.status(502).json(withWarning({ error: (err as Error).message }, auditWarning));
    }
  }
  app.post("/velociraptor/run", unlocked, (req: Request, res: Response) =>
    inBodyCase(req, () => runVql(req, res)),
  );

  // Launch a HUNT that runs the pivot VQL on ALL enrolled endpoints (packages it as a CLIENT
  // artifact, then creates the hunt). This is the dashboard's "Run hunt on all clients" action.
  async function launchHunt(req: Request, res: Response) {
    const vql = typeof req.body?.vql === "string" ? req.body.vql.trim() : "";
    const description = typeof req.body?.description === "string" ? req.body.description : "";
    if (!vql) return res.status(400).json({ error: "vql is required" });
    const inputProblem = vqlInputProblem(vql);
    if (inputProblem) return res.status(400).json({ error: inputProblem });
    const expirySeconds = normalizeHuntExpirySeconds(req.body?.expirySeconds); // relative; defaults to one hour
    const caseId = await auditCase(req, res);
    if (caseId === null) return;
    // The named case's own server set, or the default set for a case-less call. Never a fallback.
    const vc = caseId ? caseVelo(ctx, caseId, res) : defaultVelo(ctx, res);
    if (!vc) return;
    try {
      logLine(`[velociraptor] launch hunt: ${description.slice(0, 80)} (expires in ${expirySeconds}s)`);
      const result = await vc.client.launchHunt(vql, description, { expirySeconds });
      logLine(
        `[velociraptor] hunt launched -> ${result.huntId} (artifact ${result.artifact}, ${result.sources.length} source(s))`,
      );
      const auditWarning = await record(
        caseId,
        "launch-hunt",
        `fleet hunt ${result.huntId} "${clip(description, DESCRIPTION_DETAIL_LIMIT)}" launched on all clients: ${clip(vql, VQL_DETAIL_LIMIT)}`,
        "success",
        result.huntId,
      );
      return res.status(200).json(withWarning(result, auditWarning));
    } catch (err) {
      logLine(`[velociraptor] hunt ERROR: ${(err as Error).message}`);
      const auditWarning = await record(
        caseId,
        "launch-hunt",
        `fleet hunt "${clip(description, DESCRIPTION_DETAIL_LIMIT)}" failed: ${(err as Error).message} — ${clip(vql, VQL_DETAIL_LIMIT)}`,
        "error",
      );
      return res.status(502).json(withWarning({ error: (err as Error).message }, auditWarning));
    }
  }
  app.post("/velociraptor/hunt", unlocked, (req: Request, res: Response) =>
    inBodyCase(req, () => launchHunt(req, res)),
  );
}
