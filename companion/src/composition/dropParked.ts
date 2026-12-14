/**
 * Drop files that wait for a tool (#3624).
 *
 * A raw file no text importer reads, with no auto-run tool for its type, is reported as pending and
 * left in drop/ so the banner's "Run <tool>" can act on it. The settle check calls an unchanged file
 * ready on every poll, so every poll used to register a new "import" job that did nothing, log
 * "0 imported, 0 failed" and push a drop-status change to every open dashboard — which then re-read
 * its heavy panels. On a large case that loop never let the dashboard settle (#3620).
 *
 * A file reported pending is remembered here with the version that was evaluated and the tool setup
 * it was evaluated under. A poll whose ready files are ALL such files, unchanged, under the same tool
 * setup, has nothing to do: no job, no sweep, no push. Anything else (a new or changed file, any edit
 * to the tool configuration, the spawner appearing) runs the full sweep exactly as before, so the
 * banner, the incremental status writes and hunt preparation are untouched; the stored status from the
 * last sweep already lists the waiting files.
 */
import { CaseKeyedMap } from "../storage/caseKeyedState.js";

interface Parked {
  size: number;
  mtimeMs: number;
  setup: string;
}

interface ReadyFile {
  relpath: string;
  size: number;
  mtimeMs: number;
}

export interface DropParked {
  /** True when every ready file is a waiting file already reported, unchanged, under the same setup. */
  onlyParked(caseId: string, ready: readonly ReadyFile[]): boolean;
  /** After a sweep: remember what it left pending, forget what it did not. */
  record(caseId: string, ready: readonly ReadyFile[], pending: readonly { relpath: string }[]): void;
}

/** The tool configuration and the process spawner decide whether a raw file can run now. */
export function createDropParked(
  casesRoot: () => string,
  configs: () => ReadonlyMap<string, unknown>,
  hasSpawner: boolean,
): DropParked {
  const setup = (): string => toolSetupKey(configs(), hasSpawner);
  const parked = new CaseKeyedMap<Map<string, Parked>>(casesRoot);
  return {
    onlyParked(caseId, ready) {
      const mine = parked.get(caseId);
      if (!mine || ready.length === 0) return false;
      const now = setup();
      return ready.every((f) => {
        const p = mine.get(f.relpath);
        return !!p && p.size === f.size && p.mtimeMs === f.mtimeMs && p.setup === now;
      });
    },
    record(caseId, ready, pending) {
      const now = setup();
      const waiting = new Set(pending.map((p) => p.relpath));
      const next = new Map<string, Parked>();
      for (const f of ready)
        if (waiting.has(f.relpath)) next.set(f.relpath, { size: f.size, mtimeMs: f.mtimeMs, setup: now });
      parked.set(caseId, next);
    },
  };
}

/** The tool setup as one comparable string: every configured tool's settings, and the spawner. */
export function toolSetupKey(configs: ReadonlyMap<string, unknown>, hasSpawner: boolean): string {
  return JSON.stringify([
    hasSpawner,
    [...configs.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
  ]);
}
