import { prepareAggregatedRow } from "./eventAggregate.js";
import { loadCollectorInfrastructure, type CollectorInfrastructure } from "./collectorDeployment.js";
import { currentImportPreGrader, type RowPreGrader } from "./importPreGradeScope.js";
import { SEVERITY_RANK } from "./stateTypes.js";
import type { DnsVariantKeeper } from "./dnsRecord.js";
import type { MappedEvent } from "./siemImport.js";

/**
 * The import's tagger rules on a SIEM DNS variant about to fold (#3765). boundDnsVariants folds a
 * query's returned-value sets past its bound into one overflow row that shows none of them, BEFORE
 * the shared aggregator's pre-grade (#3727) — so a rule on a returned address (a fast-flux name's one
 * known-bad answer) never saw it. Each such variant is graded twice, as the aggregator would grade
 * it: as it stands and as its fold. Only a raise the fold would lose keeps the variant.
 *
 * Bounded work: at most two grades per over-bound row, linear in the import, and a memo of graded
 * rows (by everything the grader reads) so a repeated variant, and the fold every variant of one query
 * shares, are graded once.
 */

/** Characters of memo keys held per import; past it rows are graded without the memo (#3765). */
export const DNS_VARIANT_MEMO_CHARS = 16 * 1024 * 1024;

type Raise = Pick<MappedEvent, "severity" | "mitre" | "taggerRaisedFrom">;

/** The keeper for the import this code runs in, or undefined outside a pre-grade scope. */
export function createDnsVariantKeeper(
  grader: RowPreGrader | undefined = currentImportPreGrader(),
): DnsVariantKeeper<MappedEvent> | undefined {
  if (!grader) return undefined;
  let collector: CollectorInfrastructure | undefined;
  const memo = new Map<string, Raise | null>();
  let memoChars = 0;

  // The row's raise, or null: prepared as the aggregator prepares it, on a copy (every annotator
  // reassigns top-level fields, so the row itself is untouched), then graded.
  function raiseOf(row: MappedEvent): Raise | null {
    const probe = { ...row };
    prepareAggregatedRow(probe, (collector ??= loadCollectorInfrastructure()));
    const key = grader!.gradeKey?.(probe);
    if (key !== undefined && memo.has(key)) return memo.get(key)!;
    const graded = grader!.gradeOne(probe);
    const raise =
      graded === probe
        ? null
        : { severity: graded.severity, mitre: [...graded.mitre], taggerRaisedFrom: graded.taggerRaisedFrom };
    if (key !== undefined && memoChars + key.length <= DNS_VARIANT_MEMO_CHARS) {
      memo.set(key, raise);
      memoChars += key.length;
    }
    return raise;
  }

  return {
    lostRaise(row, folded) {
      const own = raiseOf(row);
      if (!own) return undefined;
      const fold = raiseOf({ ...row, ...folded });
      if (fold && SEVERITY_RANK[fold.severity] <= SEVERITY_RANK[own.severity]) return undefined;
      return { ...own, mitre: [...own.mitre] };
    },
  };
}
