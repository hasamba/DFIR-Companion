import type { MappedEvent } from "./siemImport.js";
import { SEVERITY_RANK, type Severity } from "./stateTypes.js";
import { currentImportPreGrader } from "./importPreGradeScope.js";
import { prepareAggregatedRow } from "./eventAggregate.js";
import { loadCollectorInfrastructure } from "./collectorDeployment.js";

/**
 * The cut of one Google Workspace summary builder (OAuth lifecycles, Takeout jobs, Drive exposure): its
 * findings, ranked by the builder, keep the first `max` and one row that counts the rest (#3752).
 *
 * The builder cuts BEFORE the shared aggregator, where the import's tagger pre-grade runs (#3727), so a
 * finding a rule would raise could be cut as Low. Inside an import scope, an over-cap list is ranked
 * by the grade the aggregator will give each row — its rules applied to the row prepared as the
 * aggregator prepares it — and the builder's order stands within a grade. The rows go on untouched:
 * the aggregator raises them, once. A row no rule raises keeps the builder's grade for the ranking, so
 * with no raise the cut is exactly the builder's.
 */
export interface RankedSummaries<T> {
  /** The builder's findings, most important first. */
  ranked: readonly T[];
  max: number;
  build(item: T): MappedEvent;
  gradeOf(item: T): Severity;
  /** The row standing for the findings past the cut, graded as the most severe of them. */
  omitted(count: number, grade: Severity): MappedEvent;
}

export function cutRankedSummaries<T>(s: RankedSummaries<T>): MappedEvent[] {
  const grader = currentImportPreGrader();
  if (!grader || s.ranked.length <= s.max) {
    const rows = s.ranked.slice(0, s.max).map((item) => s.build(item));
    if (s.ranked.length > s.max) rows.push(s.omitted(s.ranked.length - s.max, s.gradeOf(s.ranked[s.max])));
    return rows;
  }
  // Each candidate is built, prepared and graded, then let go: only its grade is kept, and the winners
  // are built again — so peak memory holds `max` rows, not one per finding. The builder is a pure
  // function of its finding, so the rebuilt row is the one graded; the aggregator prepares it the same.
  const collector = loadCollectorInfrastructure();
  const scored = s.ranked.map((item, i) => {
    const row = s.build(item);
    prepareAggregatedRow(row, collector);
    const graded = grader.gradeOne(row);
    return { i, grade: graded === row ? s.gradeOf(item) : graded.severity };
  });
  scored.sort((a, b) => SEVERITY_RANK[a.grade] - SEVERITY_RANK[b.grade] || a.i - b.i);
  const rows = scored.slice(0, s.max).map((x) => s.build(s.ranked[x.i]));
  rows.push(s.omitted(scored.length - s.max, scored[s.max].grade));
  return rows;
}
