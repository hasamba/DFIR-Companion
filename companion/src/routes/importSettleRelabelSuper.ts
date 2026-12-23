// The super-timeline half of the named-location label (#4049).
//
// labelAddressesScoped (importSettleNames.ts) labels the forensic timeline when an import teaches
// the case a named location. The super-timeline holds its own copies of those rows — and the Info
// rows that live only there — and dedups by id, so they kept their old text. They are recomputed
// from their own rows, like the rename re-home (#1508): caller names stay the raw ids.
//
// Only stamped rows: the settle labels a row as it stamps it, and the batched and streamed imports
// stamp and label their own (superWriteLabel.ts, #4054), so those are the rows that would carry the
// label had the location been uploaded first. The label is not part of a row's identity, so a
// rewrite never makes a re-collection append the row again.
//
// Write only: nothing read here reaches the forensic timeline or a model (ARCHITECTURE.md → "The
// forensic / super-timeline boundary").

import { namedAddressCarrier } from "../analysis/namedLocationCarry.js";
import type { NamedLocationLedger } from "../analysis/namedLocations.js";
import { getServerLogger } from "../logging/serverLogger.js";
import type { SuperRehomeStore } from "./importSettleRehomeSuper.js";

/**
 * Bring every stamped super-timeline row's location label to what the ledger says, an empty ledger
 * included (Undo takes the label off that way). Non-fatal, like the rename re-home. Returns true
 * when rows were, or may have been, rewritten.
 */
export async function relabelSuperCopies(
  store: Partial<SuperRehomeStore> | undefined,
  caseId: string,
  ledger: NamedLocationLedger,
): Promise<boolean> {
  if (!store?.rehome || !store.eventBatches) return false;
  const label = namedAddressCarrier(ledger);
  let rewritten = 0;
  try {
    for await (const batch of store.eventBatches(caseId)) {
      const changed = batch.flatMap((e) => {
        const next = e.importBatchId ? label(e) : e;
        return next === e ? [] : [next];
      });
      if (changed.length) rewritten += await store.rehome(caseId, changed);
    }
  } catch (error) {
    getServerLogger().warn(
      `[import] ${caseId}: super-timeline location labels not updated — ${error instanceof Error ? error.message : String(error)}`,
      { caseId },
    );
    return true; // a batch may have been written before the failure
  }
  return rewritten > 0;
}
