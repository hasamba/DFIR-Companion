import { currentImportPreGrader, type RowPreGrader } from "./importPreGradeScope.js";
import { ROW_RAISE_MEMO_CHARS, createRowRaiser } from "./rowRaiser.js";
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
 * rows (rowRaiser.ts) so a repeated variant, and the fold every variant of one query shares, are
 * graded once.
 */

/** Characters of memo keys held per import; past it rows are graded without the memo (#3765). */
export const DNS_VARIANT_MEMO_CHARS = ROW_RAISE_MEMO_CHARS;

/** The keeper for the import this code runs in, or undefined outside a pre-grade scope. */
export function createDnsVariantKeeper(
  grader: RowPreGrader | undefined = currentImportPreGrader(),
): DnsVariantKeeper<MappedEvent> | undefined {
  if (!grader) return undefined;
  const raiseOf = createRowRaiser(grader);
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
