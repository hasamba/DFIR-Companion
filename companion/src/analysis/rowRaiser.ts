import { prepareAggregatedRow } from "./eventAggregate.js";
import { loadCollectorInfrastructure, type CollectorInfrastructure } from "./collectorDeployment.js";
import type { RowPreGrader } from "./importPreGradeScope.js";
import { SEVERITY_RANK } from "./stateTypes.js";
import type { MappedEvent } from "./siemImport.js";

/**
 * The import's tagger rules on a row an importer is about to cut or fold BEFORE the shared
 * aggregator's pre-grade (#3727): the raise the aggregator would give the row, worked out early so
 * the importer can keep the row (#3765 SIEM DNS variants, #3769 network DNS shapes). The row is
 * prepared as the aggregator prepares it, on a copy (every annotator reassigns top-level fields, so
 * the row itself is untouched), then graded. A memo of graded rows, keyed by everything the grader
 * reads, makes a repeated row cost one lookup; it holds at most ROW_RAISE_MEMO_CHARS of keys.
 */

/** Characters of memo keys held per import; past it rows are graded without the memo (#3765). */
export const ROW_RAISE_MEMO_CHARS = 16 * 1024 * 1024;

export type Raise = Pick<MappedEvent, "severity" | "mitre" | "taggerRaisedFrom">;

/** The raise a row gets from `grader`, or null when no rule outranks it. */
export type RowRaiser = (row: MappedEvent) => Raise | null;

/**
 * `memo: false` for a caller whose rows never repeat a grade key (each carries its own identity
 * mark) and that caches by its own key instead (#3769): the memo would only cost a key per row.
 */
export function createRowRaiser(grader: RowPreGrader, opts: { memo?: boolean } = {}): RowRaiser {
  let collector: CollectorInfrastructure | undefined;
  const memo = new Map<string, Raise | null>();
  let memoChars = 0;
  const keyOf = opts.memo === false ? undefined : grader.gradeKey?.bind(grader);
  return (row) => {
    const probe = { ...row };
    prepareAggregatedRow(probe, (collector ??= loadCollectorInfrastructure()));
    const key = keyOf?.(probe);
    if (key !== undefined && memo.has(key)) return memo.get(key)!;
    const graded = grader.gradeOne(probe);
    const raise =
      graded === probe
        ? null
        : { severity: graded.severity, mitre: [...graded.mitre], taggerRaisedFrom: graded.taggerRaisedFrom };
    if (key !== undefined && memoChars + key.length <= ROW_RAISE_MEMO_CHARS) {
      memo.set(key, raise);
      memoChars += key.length;
    }
    return raise;
  };
}

/** The worse of two raises: the higher severity, the techniques of both (first seen first). */
export function worseRaise(a: Raise | undefined, b: Raise): Raise {
  if (!a) return { ...b, mitre: [...b.mitre] };
  const top = SEVERITY_RANK[b.severity] < SEVERITY_RANK[a.severity] ? b : a;
  return {
    severity: top.severity,
    mitre: [...new Set([...a.mitre, ...b.mitre])],
    taggerRaisedFrom: top.taggerRaisedFrom,
  };
}

/** True when `a` is a worse severity than `b`, or `b` is no raise at all. */
export const outranks = (a: Raise, b: Raise | null | undefined): boolean =>
  !b || SEVERITY_RANK[a.severity] < SEVERITY_RANK[b.severity];

/** Grades a row shape once per key; `ungraded` counts calls past the grading cap. */
export interface ShapeRaiser {
  /**
   * The shape's raise, null when no rule raises it, undefined past the cap (never graded).
   * `capped: false` grades a shape the caller's own bound already limits, past the cap too.
   */
  raise(key: string, build: () => MappedEvent, capped?: boolean): Raise | null | undefined;
  readonly ungraded: number;
}

/**
 * A raiser for row SHAPES (#3769, #3770): `build` maps the shape's first record to the row it would
 * be, graded once per shape key. A shape that keeps folding past its bound is graded once; the
 * cache holds at most ROW_RAISE_MEMO_CHARS of keys. The row memo is off: every shape row carries
 * its own identity mark, so no two rows share a grade key. Past `gradesMax` grades a new shape is
 * not graded and is counted, for a family whose distinct shapes have no read bound.
 */
export function createShapeRaiser(grader: RowPreGrader, gradesMax = Infinity): ShapeRaiser {
  const raiseOf = createRowRaiser(grader, { memo: false });
  const cache = new Map<string, Raise | null>();
  let cacheChars = 0;
  let graded = 0;
  let ungraded = 0;
  return {
    get ungraded() {
      return ungraded;
    },
    raise(key, build, capped = true) {
      const hit = cache.get(key);
      if (hit !== undefined) return hit;
      if (capped && graded >= gradesMax) {
        ungraded++;
        return undefined;
      }
      graded++;
      const raise = raiseOf(build());
      if (cacheChars + key.length <= ROW_RAISE_MEMO_CHARS) {
        cache.set(key, raise);
        cacheChars += key.length;
      }
      return raise;
    },
  };
}

/**
 * The worst-raised items first (stable: ties keep the caller's order), at most `budget` — the
 * aggregator keeps no more than its event budget, worst severity first, so a longer list is work
 * it would cut (#3770).
 */
export function worstRaisedFirst<T extends { raise: Raise }>(items: readonly T[], budget: number): T[] {
  return [...items]
    .sort((a, b) => SEVERITY_RANK[a.raise.severity] - SEVERITY_RANK[b.raise.severity])
    .slice(0, budget);
}
