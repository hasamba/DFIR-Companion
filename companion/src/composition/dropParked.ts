/**
 * Drop files that wait for a tool (#3624).
 *
 * A raw file no text importer reads, with no auto-run tool for its type, is reported as pending and
 * left in drop/ so the banner's "Run <tool>" can act on it. The settle check calls an unchanged file
 * ready on every poll, so every poll used to register a new "import" job that did nothing, log
 * "0 imported, 0 failed" and push a drop-status change to every open dashboard — which then re-read
 * its heavy panels. On a large case that loop never let the dashboard settle (#3620).
 *
 * A pending file is remembered with the version that was evaluated and its ROUTE: the tool settings,
 * whether a process spawner exists, whether its extension is claimed and which tool would take it —
 * all read when the sweep starts, so a setting changed while the sweep runs is seen on the next poll.
 * A file is remembered only once its banner row is on disk (a failed status write is swept again). A
 * poll whose ready files are ALL remembered, unchanged and on the same route, has nothing to do: no job,
 * no sweep, no push. Anything else runs the full sweep exactly as before, so the banner, the incremental
 * status writes and hunt preparation are untouched.
 *
 * The banner lists at most DROP_STATUS_MAX_LISTED rows, so past that a waiting file has no row of its
 * own (#3629). When the stored list is exactly the first rows this sweep wrote, every waiting file is
 * remembered, together with that list. The skip then holds only while the stored list is unchanged: any
 * other writer (Run tools, an archive restore, a removed file's prune) forces one sweep, which lists
 * the next rows. A case at or under the cap never reads the status here.
 *
 * Before that, a listed row whose file left drop/ is dropped from the status, the parked map and the
 * PENDING-logged set, with one push (#3635). Only a removal writes or pushes, so an idle poll stays
 * quiet; past the cap the rewrite changes the stored list, so one sweep lists the files still waiting.
 * A parked overflow file has no row to prune: when the walk no longer sees one and its lstat says
 * ENOENT (any other error keeps it), one sweep runs and rewrites the waiting total. Past the cap the
 * rows with a configured tool are listed first (listedPending), so Run tools can always reach them.
 */
import { extname } from "node:path";
import { CaseKeyedMap } from "../storage/caseKeyedState.js";
import type { ToolConfig } from "../integrations/tools/toolConfig.js";
import { listedPending } from "../analysis/dropStatus.js";
import { logLine } from "../logging/serverLogger.js";
import { goneDropRows } from "./dropPendingGone.js";

interface ReadyFile {
  relpath: string;
  size: number;
  mtimeMs: number;
}

interface Routed extends ReadyFile {
  route: string;
}

/** The ready files of one sweep with their routes, read when the sweep starts. */
export interface ParkCheck {
  skip: boolean;
  files: readonly Routed[];
}

/** What decides a raw file's route: the same inputs the sweep's own decision reads. */
export interface DropParkedDeps {
  liveToolConfigs(): Map<string, ToolConfig>;
  rawExtClaimed(ext: string): boolean;
  resolveToolForExt(ext: string, configured: Map<string, ToolConfig>): string | null;
  options: {
    toolRunner?: unknown;
    dropStatusStore?: {
      load(caseId: string): Promise<{ pendingRawInputs?: readonly { relpath: string }[] }>;
      prunePending(caseId: string, gone: readonly string[]): Promise<boolean>;
    };
    onDropStatus?: (caseId: string) => void;
  };
  /** The case's PENDING-already-logged set, so a removed file dropped again is logged again. */
  pendingLogged?: { get(caseId: string): Set<string> | undefined };
}

export interface DropParked {
  /** With `dropDir`, first drops the stored rows of waiting files that left it (#3635). */
  check(caseId: string, ready: readonly ReadyFile[], dropDir?: string): Promise<ParkCheck>;
  /** After a sweep and its status write: remember what it left pending and is listed on disk. */
  record(
    caseId: string,
    check: ParkCheck,
    pending: readonly { relpath: string; configured?: boolean }[],
  ): Promise<void>;
  /** A sweep that left nothing pending. */
  forget(caseId: string): void;
}

interface ParkedCase {
  files: Map<string, Routed>;
  /** The stored list the overflow was parked against (#3629); null when every parked file has a row. */
  stamp: string | null;
}

const NONE: ParkedCase = { files: new Map(), stamp: null };
const stampOf = (relpaths: readonly string[]) => JSON.stringify(relpaths);

export function createDropParked(casesRoot: () => string, deps: DropParkedDeps): DropParked {
  const parked = new CaseKeyedMap<ParkedCase>(casesRoot);
  const sorted = (m: Map<string, ToolConfig>) =>
    [...m.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  /** The stored banner rows, in order; null with no status store; throws when it cannot be read. */
  const storedRows = async (caseId: string): Promise<string[] | null> => {
    const statusStore = deps.options.dropStatusStore;
    if (!statusStore) return null;
    return ((await statusStore.load(caseId)).pendingRawInputs ?? []).map((p) => p.relpath);
  };
  const stampHolds = async (caseId: string, stamp: string): Promise<boolean> => {
    try {
      const rows = await storedRows(caseId);
      return rows !== null && stampOf(rows) === stamp;
    } catch {
      return false; // unreadable status: sweep, and the sweep's own write decides what to park
    }
  };
  /** A parked overflow file (no row, so no prune) the walk no longer sees, and lstat says ENOENT. */
  /** Its PENDING-logged entry goes too, so the file dropped again is logged again. */
  const overflowGone = async (
    caseId: string,
    mine: ParkedCase,
    files: readonly Routed[],
    dropDir?: string,
  ) => {
    const seen = new Set(files.map((f) => f.relpath));
    const missing = [...mine.files.keys()].filter((relpath) => !seen.has(relpath));
    if (dropDir === undefined || missing.length === 0) return false;
    const gone = await goneDropRows(dropDir, missing);
    for (const relpath of gone) deps.pendingLogged?.get(caseId)?.delete(relpath);
    return gone.length > 0;
  };
  const pruneGone = async (caseId: string, dropDir: string): Promise<void> => {
    const statusStore = deps.options.dropStatusStore;
    if (!statusStore) return;
    try {
      const gone = await goneDropRows(dropDir, (await storedRows(caseId)) ?? []);
      if (gone.length === 0 || !(await statusStore.prunePending(caseId, gone))) return;
      const mine = parked.get(caseId) ?? NONE;
      const files = new Map([...mine.files].filter(([relpath]) => !gone.includes(relpath)));
      parked.set(caseId, { files, stamp: mine.stamp }); // a kept stamp no longer matches: one sweep
      const logged = deps.pendingLogged?.get(caseId);
      for (const relpath of gone) logged?.delete(relpath);
      deps.options.onDropStatus?.(caseId);
    } catch (err) {
      logLine(`[drop] ${caseId}: could not drop removed files from the banner: ${(err as Error).message}`);
    }
  };
  return {
    async check(caseId, ready, dropDir) {
      if (dropDir !== undefined) await pruneGone(caseId, dropDir);
      const configs = deps.liveToolConfigs();
      const setup = JSON.stringify([!!deps.options.toolRunner, sorted(configs)]);
      const files = ready.map((f) => {
        const ext = extname(f.relpath).toLowerCase();
        const route = JSON.stringify([setup, deps.rawExtClaimed(ext), deps.resolveToolForExt(ext, configs)]);
        return { relpath: f.relpath, size: f.size, mtimeMs: f.mtimeMs, route };
      });
      const mine = parked.get(caseId) ?? NONE;
      const unchanged =
        files.length > 0 &&
        files.every((f) => {
          const p = mine.files.get(f.relpath);
          return !!p && p.size === f.size && p.mtimeMs === f.mtimeMs && p.route === f.route;
        });
      const skip =
        unchanged &&
        (mine.stamp === null ||
          ((await stampHolds(caseId, mine.stamp)) && !(await overflowGone(caseId, mine, files, dropDir))));
      return { skip, files };
    },
    async record(caseId, check, pending) {
      const waiting = new Set(pending.map((p) => p.relpath));
      let rows: string[] | null; // null: no status store, so no banner to wait for
      try {
        rows = await storedRows(caseId);
      } catch {
        rows = []; // unreadable status: remember nothing, the next poll sweeps again
      }
      const written = listedPending(pending).map((p) => p.relpath); // the rows the status write keeps
      // Past the cap, and this sweep's own rows are what is stored: park the overflow too (#3629).
      const overflow = rows !== null && pending.length > written.length && stampOf(rows) === stampOf(written);
      const listed = rows === null || overflow ? null : new Set(rows);
      const next = new Map<string, Routed>();
      for (const f of check.files)
        if (waiting.has(f.relpath) && (listed === null || listed.has(f.relpath))) next.set(f.relpath, f);
      parked.set(caseId, { files: next, stamp: overflow ? stampOf(written) : null });
    },
    forget(caseId) {
      parked.set(caseId, NONE);
    },
  };
}
