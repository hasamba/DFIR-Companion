import { AsyncLocalStorage } from "node:async_hooks";
import type { ImportDebugRecorder } from "./importDebug.js";
import { runWithFloorNote, type ImportFloorNote } from "./importFloorNote.js";
import type { SiemEvent } from "./siemImport.js";
import { SEVERITY_RANK, type Severity } from "./stateTypes.js";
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
/** Rows built when they are written: a parser that cuts light rows hands over how to build the full ones. */
export interface OverCapPart {
  /** True when the importer itself graded one of them above Info (hasGradedSeverity). */
  graded: boolean;
  build: () => SiemEvent[];
}

/** Rows one lazy part builds at a time. */
const LAZY_PART_ROWS = 5_000;

interface OverCapScope extends ImportFloorNote {
  parts: OverCapPart[];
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
  const own: OverCapScope = { parts: [], belowFloor, ...(debug ? { debug } : {}) };
  return scope.run(own, () => runWithFloorNote(own, fn));
}

/** True when a cut should hand its rows over: ask before building rows only this list needs. */
export const collectingOverCap = (): boolean => !!scope.getStore();

/** True when the rows under the importer's own severity option are collected too. */
export const collectingBelowFloor = (): boolean => scope.getStore()?.belowFloor ?? false;

const hasGraded = (rows: readonly { severity: Severity; taggerRaisedFrom?: Severity }[]): boolean =>
  rows.some((e) => (e.taggerRaisedFrom ?? e.severity) !== "Info");

/** Hand over rows a cut left out. */
export function collectOverCap(rows: readonly SiemEvent[]): void {
  const s = scope.getStore();
  if (s && rows.length) s.parts.push({ graded: hasGraded(rows), build: () => [...rows] });
}

/** The same for rows that are expensive to hold: `build` runs at the write, a part of `items` at a time. */
export function collectOverCapLazily<T extends { severity: Severity; taggerRaisedFrom?: Severity }>(
  items: readonly T[],
  build: (items: readonly T[]) => SiemEvent[],
): void {
  const s = scope.getStore();
  if (!s) return;
  for (let from = 0; from < items.length; from += LAZY_PART_ROWS) {
    const part = items.slice(from, from + LAZY_PART_ROWS);
    s.parts.push({ graded: hasGraded(part), build: () => build(part) });
  }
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
  if (s) s.parts = s.parts.map((p) => ({ ...p, build: () => p.build().map(amend) }));
}

/** What was collected, once: the list is empty afterwards. */
export function takeOverCap(): Pick<OverCapScope, "parts" | "floor" | "debug"> {
  const s = scope.getStore();
  if (!s) return { parts: [] };
  const { parts, floor, debug } = s;
  s.parts = [];
  return { parts, floor, debug };
}
