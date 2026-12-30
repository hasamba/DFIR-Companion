import { AsyncLocalStorage } from "node:async_hooks";
import type { ImportDebugRecorder } from "./importDebug.js";
import { runWithFloorNote, type ImportFloorNote } from "./importFloorNote.js";
import type { SiemEvent } from "./siemImport.js";
import { SEVERITY_RANK } from "./stateTypes.js";
import { isSuperCapUnlimited, superTimelineCap } from "./superTimelineCap.js";

/**
 * The rows an import's row limit (DFIR_MAX_EVENTS) cuts, collected for the super-timeline (#4384).
 *
 * Normally such a row reaches neither timeline: only the stored file holds it. When the analyst asked to
 * keep every super-timeline row (DFIR_SUPERTIMELINE_MAX=0), each cut hands its rows over here instead of
 * dropping them, and the step every import saves through writes them to the super-timeline
 * (ingest/overCapWrite.ts). The cut itself is untouched: the forensic timeline, and so what the AI reads,
 * is the same with and without the scope.
 *
 * AsyncLocalStorage, not a parameter, for the reason importPreGradeScope.ts gives: ~80 importers. Every
 * import call gets a list of its own, so what a failed import cut never reaches the next one.
 */
interface OverCapScope extends ImportFloorNote {
  rows: SiemEvent[];
  readonly debug?: ImportDebugRecorder;
  /** Also collect rows under the importer's own severity option (a hunt whose budget is spent). */
  readonly belowFloor: boolean;
}

export interface OverCapOptions {
  debug?: ImportDebugRecorder;
  belowFloor?: boolean;
}

const scope = new AsyncLocalStorage<OverCapScope>();

/** Run one import with its cut rows collected. With a super-timeline limit set, `fn` just runs. */
export function withOverCapRows<T>(fn: () => Promise<T>, opts: OverCapOptions = {}): Promise<T> {
  const outer = scope.getStore();
  if (!isSuperCapUnlimited(superTimelineCap())) return fn();
  const debug = opts.debug ?? outer?.debug;
  const belowFloor = opts.belowFloor ?? outer?.belowFloor ?? false;
  const own: OverCapScope = { rows: [], belowFloor, ...(debug ? { debug } : {}) };
  return scope.run(own, () => runWithFloorNote(own, fn));
}

/** True when a cut should hand its rows over: ask before building rows only this list needs. */
export const collectingOverCap = (): boolean => !!scope.getStore();

/** True when the rows under the importer's own severity option are collected too. */
export const collectingBelowFloor = (): boolean => scope.getStore()?.belowFloor ?? false;

/** Hand over rows a cut left out. */
export function collectOverCap(rows: readonly SiemEvent[]): void {
  const s = scope.getStore();
  if (s && rows.length) s.rows = s.rows.concat(rows);
}

/** `all` without `kept` (the same objects), handed over; `kept` is returned. */
export function keepAndCollect<T extends SiemEvent>(all: readonly T[], kept: T[]): T[] {
  if (kept.length < all.length && collectingOverCap()) {
    const keep = new Set<T>(kept);
    collectOverCap(all.filter((e) => !keep.has(e)));
  }
  return kept;
}

/** The first `max` of an ordered list; the rest is handed over. */
export const keepFirst = <T extends SiemEvent>(ordered: readonly T[], max: number): T[] =>
  keepAndCollect(ordered, ordered.slice(0, max));

/** keepFirst after ordering by severity, then by count. */
export const keepWorst = <T extends SiemEvent>(events: readonly T[], max: number): T[] =>
  keepFirst(
    [...events].sort(
      (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || (b.count ?? 1) - (a.count ?? 1),
    ),
    max,
  );

/** Change what was collected so far, as a parser finishes its kept rows (a host name, a source). */
export function amendOverCap(amend: (row: SiemEvent) => SiemEvent): void {
  const s = scope.getStore();
  if (s?.rows.length) s.rows = s.rows.map(amend);
}

/** What was collected, once: the list is empty afterwards. */
export function takeOverCap(): Pick<OverCapScope, "rows" | "floor" | "debug"> {
  const s = scope.getStore();
  if (!s) return { rows: [] };
  const { rows, floor, debug } = s;
  s.rows = [];
  return { rows, floor, debug };
}
