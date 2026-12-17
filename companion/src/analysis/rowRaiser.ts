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
