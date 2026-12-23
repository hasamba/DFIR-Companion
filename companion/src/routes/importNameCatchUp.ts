// The "label the older rows" steps of the settle, for the paths that finish an import without it: a
// resumed import and the recoveries (#4051).
//
// The live settle (importSettle.ts) runs them when the import changed a ledger. These paths cannot
// ask that — the interrupted attempt may already have saved the ledger, and a recovery has no
// baseline — so they recompute whenever the ledger holds anything. The carriers only rewrite rows
// whose text differs, so a second pass is a no-op.
//
// Never throws: it follows work that already succeeded, and a later import or synthesis labels again.

import type { InvestigationState } from "../analysis/stateTypes.js";
import type { ForensicRowStore } from "../analysis/forensicRows.js";
import { getServerLogger } from "../logging/serverLogger.js";
import { labelAddressesScoped, nameCallersScoped } from "./importSettleNames.js";
import { relabelSuperCopies } from "./importSettleRelabelSuper.js";
import type { SuperRehomeStore } from "./importSettleRehomeSuper.js";
import { runUnlocked, type RunExclusive } from "./importSettleRows.js";

export interface NameCatchUpDeps {
  stateStore: ForensicRowStore;
  runStateExclusive?: RunExclusive;
  superTimelineStore?: object;
  onSuperTimeline?: (caseId: string) => void;
}

const ledgerOf = (store: ForensicRowStore, caseId: string): Promise<InvestigationState> =>
  store.loadOverviewWithoutIocs ? store.loadOverviewWithoutIocs(caseId) : store.loadOverview(caseId);

async function guarded(caseId: string, what: string, step: () => Promise<void>): Promise<void> {
  try {
    await step();
  } catch (err) {
    getServerLogger().warn(`[import] ${caseId}: ${what} on older rows failed: ${(err as Error).message}`, {
      caseId,
    });
  }
}

/** Named-location labels (#4011, #4049): the forensic rows and the stored super-timeline copies. */
export async function catchUpLocations(deps: NameCatchUpDeps, caseId: string): Promise<void> {
  await guarded(caseId, "named-location labelling", async () => {
    const ledger = await ledgerOf(deps.stateStore, caseId);
    if (!ledger.namedLocations?.length) return;
    const lock = deps.runStateExclusive ?? runUnlocked;
    await lock(caseId, () => labelAddressesScoped(deps.stateStore, caseId, ledger));
    const superStore = deps.superTimelineStore as Partial<SuperRehomeStore> | undefined;
    if (await relabelSuperCopies(superStore, caseId, ledger)) deps.onSuperTimeline?.(caseId);
  });
}

/** Caller names (#2490). Forensic only: super-timeline copies keep the raw ids, as in the live settle. */
export async function catchUpCallers(deps: NameCatchUpDeps, caseId: string): Promise<void> {
  await guarded(caseId, "caller naming", async () => {
    const ledger = await ledgerOf(deps.stateStore, caseId);
    if (!ledger.principalNames?.length) return;
    const lock = deps.runStateExclusive ?? runUnlocked;
    await lock(caseId, () =>
      nameCallersScoped(deps.stateStore, caseId, ledger, { scanAll: true, candidateIds: [] }),
    );
  });
}
