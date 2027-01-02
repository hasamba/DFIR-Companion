import type { Express, Request, Response } from "express";
import {
  custodyPathPolicy,
  hashHandleBoth,
  isCustodyEvent,
  CUSTODY_EVENTS,
  type CustodyChainBreak,
  type CustodyMismatch,
  type CustodyStore,
} from "../analysis/custody.js";
import { buildCustodyManifest } from "../analysis/custodyManifest.js";
import { logActivity } from "../analysis/activityLog.js";
import type { RouteContext } from "./context.js";
import { openServerPath } from "./serverPathGuard.js";

export function registerCustodyRoutes(app: Express, ctx: RouteContext): void {
  const { store, options, instanceSecret } = ctx;

  // The signed manifest for this case, on demand. Signed with the instance secret, so a manifest
  // fetched here verifies on this installation and nowhere else — which is the point (#231).
  app.get("/cases/:id/custody/manifest", async (req: Request, res: Response) => {
    if (!options.custodyStore) return res.status(501).json({ error: "custody not configured" });
    const caseId = req.params.id;
    if (!(await store.caseExists(caseId)))
      return res.status(404).json({ error: `case ${caseId} does not exist` });
    try {
      return res
        .status(200)
        .json(await buildCustodyManifest(store, options.custodyStore, caseId, instanceSecret));
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  app.get("/cases/:id/custody", async (req: Request, res: Response) => {
    if (!options.custodyStore) return res.status(501).json({ error: "custody not configured" });
    const caseId = req.params.id;
    if (!(await store.caseExists(caseId)))
      return res.status(404).json({ error: `case ${caseId} does not exist` });
    try {
      const records = await options.custodyStore.load(caseId);
      return res.status(200).json({ records });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Body: { artifactPath, collectedBy?, source?, trigger? }. artifactPath is an absolute path on
  // the server and is read as given — same intentional trust level as POST /import-file and
  // DFIR_NSRL_FILE: a localhost operator tool, not an internet-facing upload. Evidence commonly
  // lives outside the case directory (mounted images, tool output dirs), so the path is not
  // constrained to it — only the deny-list in serverPathGuard.ts applies.
  app.post("/cases/:id/custody", async (req: Request, res: Response) => {
    if (!options.custodyStore) return res.status(501).json({ error: "custody not configured" });
    const caseId = req.params.id;
    if (!(await store.caseExists(caseId)))
      return res.status(404).json({ error: `case ${caseId} does not exist` });
    // #2437: a closed or archived case is refused by the central gate (composition/caseWriteGuard.ts).
    const artifactPath = typeof req.body?.artifactPath === "string" ? req.body.artifactPath.trim() : "";
    if (!artifactPath) return res.status(400).json({ error: "artifactPath is required" });
    const collectedBy = typeof req.body?.collectedBy === "string" ? req.body.collectedBy.trim() : "";
    const source = typeof req.body?.source === "string" ? req.body.source.trim() : "";
    const trigger = typeof req.body?.trigger === "string" ? req.body.trigger.trim() : "";
    // An unrecognized event is rejected rather than quietly filed as a collection: this is the route
    // an analyst uses to record a transfer or a release, and a custody chain that silently relabels
    // what happened to the evidence is worse than one that refuses the entry.
    const rawEvent = req.body?.event;
    if (rawEvent !== undefined && !isCustodyEvent(rawEvent)) {
      return res.status(400).json({ error: `event must be one of: ${CUSTODY_EVENTS.join(", ")}` });
    }
    // Case-write, so in team mode this must not become an existence + SHA-256 oracle for the
    // Companion's config or for other cases' files (#1792). This case's own files stay recordable.
    // The guard opens and judges the handle, and the hash reads that handle — never the path
    // again, so a path swapped after the check cannot be hashed (#1834).
    let hashes: { sha256: string; sha1: string };
    try {
      // The same policy verify, export and transfer re-check the path under later (#1841).
      const opened = await openServerPath(artifactPath, custodyPathPolicy(store, caseId));
      if (opened.refusal) return res.status(opened.refusal.status).json({ error: opened.refusal.error });
      try {
        hashes = await hashHandleBoth(opened.file.handle);
      } finally {
        await opened.file.handle.close();
      }
    } catch (err) {
      return res.status(400).json({ error: `could not read artifact: ${(err as Error).message}` });
    }
    try {
      const record = await options.custodyStore.record(caseId, {
        artifactPath,
        sha256: hashes.sha256,
        sha1: hashes.sha1,
        collectedBy: collectedBy || "analyst",
        collectedAt: new Date().toISOString(),
        source,
        trigger,
        caseId,
        event: rawEvent,
      });
      void logActivity(options.activityLogStore, options.onActivity, caseId, {
        category: "triage",
        action: "custody-record",
        actor: collectedBy || "analyst",
        detail: `recorded custody for ${artifactPath} (${hashes.sha256.slice(0, 12)}…)`,
      });
      return res.status(201).json({ ok: true, record });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });

  // Verify ONE case in the background — what the dashboard fires when an analyst opens a case
  // (#231). Returns immediately: a case with a 40 GB image would otherwise hold the request open
  // for minutes. Throttled inside the monitor, so flipping between cases re-hashes nothing.
  app.post("/cases/:id/custody/verify", async (req: Request, res: Response) => {
    if (!options.integrityMonitor)
      return res.status(501).json({ error: "evidence integrity monitor not configured" });
    const caseId = req.params.id;
    if (!(await store.caseExists(caseId)))
      return res.status(404).json({ error: `case ${caseId} does not exist` });
    void options.integrityMonitor.verifyCaseIfStale(caseId).catch(() => {
      /* alerting happens inside the monitor */
    });
    return res.status(202).json({ started: true });
  });

  // #3195: one verify per case at a time. Concurrent calls for a case join the run in flight and get
  // its answer; the entry is dropped when the run settles, so there is no time cache — a "Verify now"
  // after a run has finished always re-hashes. Not behind the heavy-read gate: a re-hash of a large
  // image can take minutes and would hold a slot the case-open reads need.
  const verifyRuns = new Map<string, Promise<CustodyVerifyAnswer>>();

  app.get("/cases/:id/custody/verify", async (req: Request, res: Response) => {
    const custodyStore = options.custodyStore;
    if (!custodyStore) return res.status(501).json({ error: "custody not configured" });
    const caseId = req.params.id;
    if (!(await store.caseExists(caseId)))
      return res.status(404).json({ error: `case ${caseId} does not exist` });
    let run = verifyRuns.get(caseId);
    if (!run) {
      const started = verifyCustody(custodyStore, caseId, (detail) =>
        logActivity(options.activityLogStore, options.onActivity, caseId, {
          category: "triage",
          action: "custody-verify",
          detail,
        }),
      ).finally(() => verifyRuns.delete(caseId));
      verifyRuns.set(caseId, started);
      run = started;
    }
    try {
      return res.status(200).json(await run);
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  });
}

interface CustodyVerifyAnswer {
  ok: boolean;
  mismatches: CustodyMismatch[];
  chainBreaks: CustodyChainBreak[];
}

/** One verify run; logs its activity line once, however many callers share it (#3195). */
async function verifyCustody(
  custodyStore: CustodyStore,
  caseId: string,
  log: (detail: string) => Promise<void>,
): Promise<CustodyVerifyAnswer> {
  // Two independent questions: did the EVIDENCE change (re-hash each artifact), and did the LOG
  // change (walk the chain). Either alone misses a whole class of tampering — swapping a file
  // leaves the chain intact, and rewriting who collected it leaves every hash intact.
  const [mismatches, chainBreaks] = await Promise.all([
    custodyStore.verifyIntegrity(caseId),
    custodyStore.verifyChain(caseId),
  ]);
  const problems = [
    mismatches.length ? `${mismatches.length} mismatch(es)` : "",
    chainBreaks.length ? `${chainBreaks.length} chain break(s)` : "",
  ].filter(Boolean);
  await log(problems.length === 0 ? "integrity verified — no mismatches, chain intact" : problems.join(", "));
  return { ok: problems.length === 0, mismatches, chainBreaks };
}
