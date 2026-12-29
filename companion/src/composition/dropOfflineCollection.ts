/**
 * A Velociraptor offline collection zip dropped into a case (#3336). Checked BEFORE the hunt-export
 * handler and the raw-tool routing: until this, such a zip was not a hunt (no `hunt_info.json`) and
 * went to the raw-tool path like any other `.zip` — pending, or handed to SO-CRATES.
 *
 * - Plain, or encrypted and opened by a password of one of this case's collector builds: imported;
 *   the sweep then moves the zip to `_processed/` (or `_failed/` when nothing imported).
 * - Encrypted and no known password opens it: PARKED in `drop/_encrypted/<its path>` — a reserved
 *   folder the sweep never re-reads — with a PENDING line in drop-log.txt. The dashboard lists the
 *   folder and the analyst types the password once (`unlockParkedCollection`); it is never stored.
 */
import { join } from "node:path";
import { appendDropLog, formatDropLogLines, type DropLogEntry } from "../analysis/dropLog.js";
import { DROP_ENCRYPTED, DROP_FAILED, DROP_PROCESSED } from "../analysis/dropScan.js";
import { moveWithinDrop } from "../analysis/dropHeldFiles.js";
import { assetHostFromDropRelpath } from "../analysis/assetHost.js";
import { logLine } from "../logging/serverLogger.js";
import { LinkGuardError, openNoFollow, withReadRoot } from "../storage/noFollowRead.js";
import type { DropOutcome } from "./dropBatch.js";
import type { HandleHuntZip, HuntZipArgs } from "./dropHuntZip.js";
import {
  prepareOfflineCollection,
  runOfflineCollection,
  type OfflineCollectionDeps,
  type Prepared,
} from "./offlineCollectionImport.js";

export interface OfflineDropDeps extends OfflineCollectionDeps {
  stateDir: (caseId: string) => string;
  /** Tell the dashboard the drop folder changed (a collection was parked). */
  onParked?: (caseId: string) => void;
}

const NOT_COLLECTION_MEMORY = 2000;
export const PARKED_NOTE =
  "encrypted Velociraptor collection — no password from this case's collectors opens it; moved to _encrypted/, enter its password in the dashboard";

async function log(dropDir: string, entries: DropLogEntry[]): Promise<void> {
  await appendDropLog(dropDir, formatDropLogLines(entries, new Date().toISOString())).catch((e) =>
    logLine(`[drop] log append failed: ${(e as Error).message}`),
  );
}

/** Import a prepared collection read from `fullPath` (relpath `rel` in drop/) into an outcome. */
async function importPrepared(
  deps: OfflineDropDeps,
  prepared: Prepared,
  a: { caseId: string; rel: string; size: number; handle: Awaited<ReturnType<typeof openNoFollow>> },
  onProgress?: HuntZipArgs["onProgress"],
): Promise<DropOutcome> {
  if (prepared.kind === "refused") return { ok: false, reason: prepared.reason };
  if (prepared.kind !== "ready") return { ok: false, reason: "not a Velociraptor offline collection" };
  try {
    const { summary, interrupted } = await runOfflineCollection(deps, prepared, {
      caseId: a.caseId,
      ledger: { stateDir: deps.stateDir(a.caseId), relpath: a.rel, size: a.size, handle: a.handle },
      onProgress: (done, total, current) => onProgress?.({ done, total, ...(current ? { current } : {}) }),
    });
    if (interrupted) return { ok: false, deferred: interrupted };
    if (!summary.ok) return { ok: false, reason: summary.text };
    // runOfflineCollection wrote the import's activity entry (#3357), so the sweep adds none (#3368).
    const counts = summary.counts ? { counts: summary.counts } : {};
    return { ok: true, warning: summary.text, ...counts, selfLogged: true };
  } finally {
    await prepared.collection.close();
  }
}

/** The drop sweep's zip handler with offline collections checked first; `deps` null → `next` only. */
export function withOfflineCollections(deps: OfflineDropDeps | null, next: HandleHuntZip): HandleHuntZip {
  if (!deps) return next;
  const notCollection = new Set<string>();
  return async (args) => {
    const key = `${args.fullPath}\0${args.file.size}\0${args.file.mtimeMs}`;
    if (notCollection.has(key)) return next(args);
    const rel = args.file.relpath.replace(/\\/g, "/");
    const handle = await openNoFollow(args.fullPath);
    try {
      const prepared = await prepareOfflineCollection(deps, {
        caseId: args.caseId,
        handle,
        fileName: rel,
        declaredHost: assetHostFromDropRelpath(rel),
      });
      if (prepared.kind === "not-collection") {
        if (notCollection.size >= NOT_COLLECTION_MEMORY) notCollection.clear();
        notCollection.add(key);
      } else if (prepared.kind === "needs-password") {
        return await park(deps, args, rel);
      } else {
        return await importPrepared(
          deps,
          prepared,
          { caseId: args.caseId, rel, size: args.file.size, handle },
          args.onProgress,
        );
      }
    } finally {
      await handle.close().catch(() => undefined);
    }
    return next(args);
  };
}

async function park(deps: OfflineDropDeps, args: HuntZipArgs, rel: string): Promise<DropOutcome> {
  let to: string;
  try {
    to = await moveWithinDrop(args.dropDir, rel, `${DROP_ENCRYPTED}/${rel}`);
  } catch (err) {
    return {
      ok: false,
      deferred: `could not set the encrypted collection aside (${(err as Error).message})`,
    };
  }
  await log(args.dropDir, [{ status: "PENDING", relpath: to, reason: PARKED_NOTE }]);
  deps.onParked?.(args.caseId);
  return { ok: false, deferred: `${PARKED_NOTE} (${to})` };
}

export type UnlockResult =
  { status: "wrong-password"; reason: string } | { status: "done"; outcome: DropOutcome; movedTo: string };

/**
 * Import a parked collection (`rel` under drop/_encrypted/) with the analyst's password, tried with
 * the case's build passwords, used once and never stored. Done → moved to `_processed/` or `_failed/`
 * under its original path; a wrong password leaves it parked.
 */
export function unlockParkedCollection(deps: OfflineDropDeps, a: UnlockRequest): Promise<UnlockResult> {
  return withReadRoot(a.dropDir, () => unlockWithinRoot(deps, a)); // #4357
}

type UnlockRequest = { caseId: string; dropDir: string; rel: string; password: string };

/** The import is over either way: a move that fails afterwards is told, never reported as its failure (#4365). */
function withMoveFailure(outcome: DropOutcome, folder: string, why: string): DropOutcome {
  const left = `could not be moved to ${folder}/ (${why}) — left in ${DROP_ENCRYPTED}/`;
  return outcome.ok
    ? {
        ...outcome,
        warning: [outcome.warning, left, "it is imported, so do not unlock it again"]
          .filter(Boolean)
          .join("; "),
      }
    : { ...outcome, reason: `${outcome.reason ?? "import failed"}; ${left}` };
}

async function unlockWithinRoot(deps: OfflineDropDeps, a: UnlockRequest): Promise<UnlockResult> {
  if (!a.rel.startsWith(`${DROP_ENCRYPTED}/`)) throw new Error("not a parked collection");
  let handle: Awaited<ReturnType<typeof openNoFollow>>;
  try {
    handle = await openNoFollow(join(a.dropDir, ...a.rel.split("/")));
  } catch (err) {
    if (!(err instanceof LinkGuardError)) throw err;
    // Reported here: this read never reaches the sweep's catch, and the error names a server path.
    const reason = `${err.kind} detected in drop folder — refused to read (security)`;
    await log(a.dropDir, [{ status: "FAILED", relpath: a.rel, reason }]);
    return { status: "done", outcome: { ok: false, reason }, movedTo: a.rel };
  }
  let outcome: DropOutcome;
  try {
    const size = (await handle.stat()).size;
    const prepared = await prepareOfflineCollection(deps, {
      caseId: a.caseId,
      handle,
      fileName: a.rel,
      typedPassword: a.password,
      declaredHost: assetHostFromDropRelpath(a.rel.slice(DROP_ENCRYPTED.length + 1)),
    });
    if (prepared.kind === "needs-password") return { status: "wrong-password", reason: prepared.reason };
    outcome = await importPrepared(deps, prepared, { caseId: a.caseId, rel: a.rel, size, handle });
  } finally {
    await handle.close().catch(() => undefined);
  }
  if (outcome.deferred) return { status: "done", outcome, movedTo: a.rel }; // stays parked; try again
  const original = a.rel.slice(DROP_ENCRYPTED.length + 1);
  const folder = outcome.ok ? DROP_PROCESSED : DROP_FAILED;
  let movedTo = a.rel;
  try {
    movedTo = await moveWithinDrop(a.dropDir, a.rel, `${folder}/${original}`);
  } catch (err) {
    // A file system error names a server path, and this text reaches the browser: its code only.
    const { code, message } = err as NodeJS.ErrnoException;
    outcome = withMoveFailure(outcome, folder, code ?? message);
  }
  await log(a.dropDir, [
    outcome.ok
      ? { status: "IMPORTED", relpath: original, ...(outcome.warning ? { reason: outcome.warning } : {}) }
      : { status: "FAILED", relpath: original, reason: outcome.reason ?? "import failed" },
  ]);
  return { status: "done", outcome, movedTo };
}
