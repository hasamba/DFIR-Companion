// The settle step that shows a service principal's name after its id on Azure activity rows (#2490,
// analysis/principalNameCarry.ts), over the rows it can change rather than the whole case (#1874).
//
// It runs AFTER demote: only rows that stay in the forensic timeline are rewritten, the tagger has
// already graded the raw text, and the super-timeline copies (dual-written before) keep the raw id.
// A ledger change (a name learned, a conflict, a name forgotten) can rename ANY old row, so the
// whole forensic timeline is scanned page by page then; otherwise only this import's own rows.

import type { ForensicEvent, InvestigationState } from "../analysis/stateTypes.js";
import { SCAN_PAGE_ROWS, type ForensicRowStore } from "../analysis/forensicRows.js";
import { principalNameCarrier } from "../analysis/principalNameCarry.js";
import { namedAddressCarrier } from "../analysis/namedLocationCarry.js";
import { rewriteByIdInPages } from "./importSettleRows.js";

export async function nameCallersScoped(
  store: ForensicRowStore,
  caseId: string,
  ledger: Pick<InvestigationState, "principalNames">,
  // candidateIds: this import's rows the carrier rewrites, picked by the paged settle (#2713).
  opts: { scanAll: boolean; candidateIds: readonly string[] },
): Promise<number> {
  const carry = principalNameCarrier(ledger);
  const ids = new Set<string>(opts.candidateIds);
  const read = (batch: readonly ForensicEvent[]): void => {
    for (const e of batch) if (carry(e) !== e) ids.add(e.id);
  };
  if (opts.scanAll) {
    for await (const batch of store.forensicTimelineBatches(caseId, { limit: SCAN_PAGE_ROWS })) read(batch);
  }
  if (!ids.size) return 0;
  // Re-read under the caller's lock: a candidate may be stale, or gone after demote.
  return rewriteByIdInPages(store, caseId, [...ids], carry);
}

/**
 * A named-location ledger change (#4011) can label any old forensic row, so the whole timeline is
 * scanned then; this import's own rows were labelled at the stamp (importSettlePaged.ts).
 */
export async function labelAddressesScoped(
  store: ForensicRowStore,
  caseId: string,
  ledger: Pick<InvestigationState, "namedLocations">,
): Promise<number> {
  const carry = namedAddressCarrier(ledger);
  const ids: string[] = [];
  for await (const batch of store.forensicTimelineBatches(caseId, { limit: SCAN_PAGE_ROWS }))
    for (const e of batch) if (carry(e) !== e) ids.push(e.id);
  return ids.length ? rewriteByIdInPages(store, caseId, ids, carry) : 0;
}
