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
 * A file is remembered only once its banner row is on disk (a failed status write, or a row past the
 * status list's cap, is swept again). A poll whose ready files are ALL remembered, unchanged and on the
 * same route, has nothing to do: no job, no sweep, no push. Anything else runs the full sweep exactly as
 * before, so the banner, the incremental status writes and hunt preparation are untouched.
 */
import { extname } from "node:path";
import { CaseKeyedMap } from "../storage/caseKeyedState.js";
import type { ToolConfig } from "../integrations/tools/toolConfig.js";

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
    };
  };
}

export interface DropParked {
  check(caseId: string, ready: readonly ReadyFile[]): ParkCheck;
  /** After a sweep and its status write: remember what it left pending and is listed on disk. */
  record(caseId: string, check: ParkCheck, pending: readonly { relpath: string }[]): Promise<void>;
  /** A sweep that left nothing pending. */
  forget(caseId: string): void;
}

export function createDropParked(casesRoot: () => string, deps: DropParkedDeps): DropParked {
  const parked = new CaseKeyedMap<Map<string, Routed>>(casesRoot);
  const sorted = (m: Map<string, ToolConfig>) =>
    [...m.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return {
    check(caseId, ready) {
      const configs = deps.liveToolConfigs();
      const setup = JSON.stringify([!!deps.options.toolRunner, sorted(configs)]);
      const files = ready.map((f) => {
        const ext = extname(f.relpath).toLowerCase();
        const route = JSON.stringify([setup, deps.rawExtClaimed(ext), deps.resolveToolForExt(ext, configs)]);
        return { relpath: f.relpath, size: f.size, mtimeMs: f.mtimeMs, route };
      });
      const mine = parked.get(caseId);
      const skip =
        !!mine &&
        files.length > 0 &&
        files.every((f) => {
          const p = mine.get(f.relpath);
          return !!p && p.size === f.size && p.mtimeMs === f.mtimeMs && p.route === f.route;
        });
      return { skip, files };
    },
    async record(caseId, check, pending) {
      const waiting = new Set(pending.map((p) => p.relpath));
      let listed: Set<string> | null = null; // null: no status store, so no banner to wait for
      if (deps.options.dropStatusStore) {
        try {
          const status = await deps.options.dropStatusStore.load(caseId);
          listed = new Set((status.pendingRawInputs ?? []).map((p) => p.relpath));
        } catch {
          listed = new Set(); // unreadable status: remember nothing, the next poll sweeps again
        }
      }
      const next = new Map<string, Routed>();
      for (const f of check.files)
        if (waiting.has(f.relpath) && (listed === null || listed.has(f.relpath))) next.set(f.relpath, f);
      parked.set(caseId, next);
    },
    forget(caseId) {
      parked.set(caseId, new Map());
    },
  };
}
