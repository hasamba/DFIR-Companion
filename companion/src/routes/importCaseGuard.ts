import type { Express, NextFunction, Request, Response } from "express";
import type { CaseStore } from "../storage/caseStore.js";
import { parseAssetHost } from "../analysis/assetHost.js";
import { admitIngest, CaseArchivingError } from "../analysis/caseIngestAdmission.js";

// Every POST route that ingests evidence into a case: the unified sniffing import, the server-side
// file import, and each per-format importer. Kept as ONE list so the existence guard below is
// mounted across all of them at once — tests/server/importMissingCase.test.ts walks the live
// Express router and fails if a new /cases/:id/import* POST route is added without being listed.
//
// Excludes /cases/:id/import/undo and /import/redo (they replay state that is already in the case,
// and 501 without an undo store) and the GET /import-meta, /drop-status readers.
export const EVIDENCE_IMPORT_ROUTES = [
  "import",
  "import-file",
  "import-upload", // the raw-body upload (#2336): guarded here before its body is read
  "import-csv",
  "import-log",
  "import-thor",
  "import-siem",
  "import-chainsaw",
  "import-hayabusa",
  "import-velociraptor",
  "import-network",
  "import-kape",
  "import-cybertriage",
  "import-m365",
  "import-leapp",
  "import-mac-login-item",
  "import-binary",
  "import-aws",
  "import-cloud-activity",
  "import-plaso",
  "import-sandbox",
  "import-memory",
  "import-email",
  "import-thehive",
  "import-auditd",
  "import-journald",
  "import-sysdig",
  "import-wazuh",
] as const;

// Evidence-first guard for every import route — parity with POST /captures and GET /state, which
// already 404 an unknown case. The companion never creates a case as a side effect of ingesting
// evidence (see CaseStore.caseExists): creation is a deliberate dashboard action.
//
// The "Connect" toolbar action attaches to a case id WITHOUT creating it, so a typo'd or
// never-created id used to 202-"accept" an import and orphan it on disk — the raw evidence, an
// imports.jsonl line, a custody record and a session log, all under a directory with no case.json
// that GET /cases therefore never lists. The analyst saw success and the evidence was gone.
//
// Mounted as ONE handler ahead of the route handlers rather than repeated inside each of them:
// routes/import.ts is size-frozen (#384), and a single mount cannot drift route to route.
//
// Runs before each route's own payload parsing: an unknown case id is not a payload problem, and
// nothing should touch disk before the case identity is settled.
//
// It also carries the closed/archived half of the contract (#2054): a case that exists but is
// closed or archived gets 423, the same as POST /events and /iocs. That check used to live inline
// in /import and /import-file only, so every per-format route still 202-accepted evidence into a
// frozen case. An archived case satisfies caseExists() (caseDir() falls back to _archived/), so
// it reaches the status check and gets its 423 rather than collapsing into the 404.
export function registerImportCaseGuard(app: Express, store: CaseStore): void {
  const paths = EVIDENCE_IMPORT_ROUTES.map((route) => `/cases/:id/${route}`);
  app.post(paths, async (req: Request, res: Response, next: NextFunction) => {
    const caseId = req.params.id;
    // #1903/#1920: reserve the case against an archive from before the route writes anything until
    // its response closes — by then the import has finished, registered its job, or queued for the
    // import section. While an archive is building its file, refuse before anything is written.
    try {
      res.once("close", admitIngest(store.casesRoot, caseId));
    } catch (err) {
      if (err instanceof CaseArchivingError) return res.status(409).json({ error: err.message });
      throw err;
    }
    try {
      if (!(await store.caseExists(caseId))) {
        return res
          .status(404)
          .json({ error: `case ${caseId} does not exist — create it in the dashboard first` });
      }
    } catch (err) {
      return next(err);
    }
    const refusal = await frozenCaseRefusal(store, caseId);
    if (refusal) return res.status(423).json({ error: refusal });
    return next();
  });
}

/**
 * The closed/archived half of the ingest contract (#2054, #2071), kept as one message source: the
 * 423 text for a closed or archived case, or null when the case may take evidence. A case whose
 * metadata cannot be read is not refused here, because existence is each caller's own 404 check.
 *
 * `purpose` ends the sentence. Ingest routes say "importing evidence", and the manual /events and
 * /iocs gate (composition/caseWriteGuard.ts) keeps its "adding evidence" wording.
 */
/**
 * True when the case is closed or archived (#2437). For a read path that must not write a frozen
 * case. Unreadable metadata counts as not frozen, as in frozenCaseRefusal below.
 */
export async function isFrozenCase(store: CaseStore, caseId: string): Promise<boolean> {
  const status = (await store.getCaseMeta(caseId).catch(() => null))?.status;
  return status === "closed" || status === "archived";
}

export async function frozenCaseRefusal(
  store: Pick<CaseStore, "getCaseMeta">,
  caseId: string,
  purpose = "importing evidence",
): Promise<string | null> {
  const status = (await store.getCaseMeta(caseId).catch(() => null))?.status;
  if (status !== "closed" && status !== "archived") return null;
  const action = status === "archived" ? "restore it" : "reopen it";
  return `Case "${caseId}" is ${status} — ${action} before ${purpose}`;
}

/** The case was closed or archived while a locked write waited for the state lock (#2404, #3327). */
export class CaseFrozenWhileWaitingError extends Error {}

/** What runUnfrozenExclusive needs: the case metadata and the per-case state lock (a RouteContext fits). */
export interface UnfrozenExclusiveDeps {
  store: Pick<CaseStore, "getCaseMeta">;
  runStateExclusive<T>(caseId: string, fn: () => Promise<T>): Promise<T>;
}

/**
 * Run an analyst write's section under the case state lock, re-checking the case on entry (#3327).
 * The request-time gate (composition/caseWriteGuard.ts) checks the case before the write queues;
 * a close from another tab does not take the lock, so it can land while the write waits. A frozen
 * case throws CaseFrozenWhileWaitingError before `fn` runs, so nothing after the section runs either.
 * Opt-in per analyst route: the lock itself stays unchecked, because a running import still
 * finishes on a closed case (#2404).
 */
export function runUnfrozenExclusive<T>(
  deps: UnfrozenExclusiveDeps,
  caseId: string,
  fn: () => Promise<T>,
  purpose = "changing it",
): Promise<T> {
  return deps.runStateExclusive(caseId, async () => {
    const refusal = await frozenCaseRefusal(deps.store, caseId, purpose);
    if (refusal) throw new CaseFrozenWhileWaitingError(refusal);
    return fn();
  });
}

/** 423 for a write refused by runUnfrozenExclusive, otherwise the route's own error status. */
export function lockedWriteStatus(err: unknown, fallback = 500): number {
  return err instanceof CaseFrozenWhileWaitingError ? 423 : fallback;
}

// The two routes that consume the analyst's "asset for this import" (#1496): the unified sniffing
// import and the server-side file import both thread it through buildImportBase. Every other route
// in EVIDENCE_IMPORT_ROUTES builds its options from its own body fields and never reads it.
const ASSET_HOST_ROUTES = ["import", "import-file"] as const;
type AssetHostRoute = (typeof ASSET_HOST_ROUTES)[number];

const ASSET_HOST_ACCEPTED_ON = ASSET_HOST_ROUTES.map((route) => `/cases/:id/${route}`).join(" and ");

const isAssetHostRoute = (route: (typeof EVIDENCE_IMPORT_ROUTES)[number]): route is AssetHostRoute =>
  (ASSET_HOST_ROUTES as readonly string[]).includes(route);

/**
 * The analyst's "asset for this import" (#1496) is validated AHEAD of the two generic routes, so a
 * present-but-malformed value is refused with its reason instead of being ignored — an analyst who
 * declared a host and got a 202 would believe every record landed on it. The normalised value is
 * written back onto the body for buildImportBase to read; an absent or blank value passes through
 * as no declaration.
 *
 * On every OTHER route in EVIDENCE_IMPORT_ROUTES a present, non-blank declaration is refused with
 * a 400 that names the two routes that accept it (#1509). Those dedicated per-format routes never
 * read the field, and the alternative — a 202 that quietly dropped the declared host — is exactly
 * the failure this guard exists to prevent. The generic /import route already sniffs every format
 * the dedicated routes take and threads the declaration, so the caller has a route that honours it.
 * An absent or blank value passes through unchanged.
 *
 * Mounted after the case-existence guard, on the same path list, and ahead of the dedicated route
 * handlers so the refusal runs before any route's own body parsing.
 */
export function registerImportAssetHostGuard(app: Express): void {
  const accepting: string[] = [];
  const refusing: string[] = [];
  for (const route of EVIDENCE_IMPORT_ROUTES) {
    if (route === "import-upload") continue; // takes and validates its declaration in the query (#2336)
    (isAssetHostRoute(route) ? accepting : refusing).push(`/cases/:id/${route}`);
  }

  app.post(accepting, (req: Request, res: Response, next: NextFunction) => {
    const parsed = parseAssetHost(req.body?.assetHost);
    if (!parsed.ok) return res.status(400).json({ error: parsed.error });
    if (req.body && typeof req.body === "object") req.body.assetHost = parsed.host || undefined;
    return next();
  });

  app.post(refusing, (req: Request, res: Response, next: NextFunction) => {
    const raw = req.body?.assetHost;
    const declared = typeof raw === "string" ? raw.trim() !== "" : raw !== undefined && raw !== null;
    if (!declared) return next();
    return res.status(400).json({
      error: `assetHost is accepted only by ${ASSET_HOST_ACCEPTED_ON} — this route ignores it; send the file to one of those routes to land it on the declared host`,
    });
  });
}
