// The "label the older rows" steps of the settle, for the paths that finish an import without it: a
// resumed import and the recoveries (#4051), host renames included (#4073).
//
// The live settle (importSettle.ts) runs them when the import changed a ledger. These paths cannot
// ask that — the interrupted attempt may already have saved the ledger, and a recovery has no
// baseline — so they recompute whenever the ledger holds anything. The carriers only rewrite rows
// whose text differs, so a second pass is a no-op.
//
// Never throws: it follows work that already succeeded, and a later import or synthesis labels again.

import type { InvestigationState } from "../analysis/stateTypes.js";
import { SCAN_PAGE_ROWS, type ForensicRowStore } from "../analysis/forensicRows.js";
import { getServerLogger } from "../logging/serverLogger.js";
import { hostRenameCarrier } from "../analysis/hostRenameCarry.js";
import { labelAddressesScoped, nameCallersScoped } from "./importSettleNames.js";
import { relabelSuperCopies } from "./importSettleRelabelSuper.js";
import { rehomeSuperTimeline, type SuperRehomeStore } from "./importSettleRehomeSuper.js";
import { rewriteByIdInPages, runUnlocked, type RunExclusive } from "./importSettleRows.js";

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

/** Host renames (#1495, #1508): older forensic rows and the stored super-timeline copies. */
async function catchUpRenames(deps: NameCatchUpDeps, caseId: string): Promise<void> {
  await guarded(caseId, "host renaming", async () => {
    const ledger = await ledgerOf(deps.stateStore, caseId);
    if (!ledger.hostRenames?.length) return;
    const carry = hostRenameCarrier(ledger);
    const lock = deps.runStateExclusive ?? runUnlocked;
    await lock(caseId, async () => {
      const ids: string[] = [];
      for await (const page of deps.stateStore.forensicTimelineBatches(caseId, { limit: SCAN_PAGE_ROWS }))
        for (const e of page) if (carry(e) !== e) ids.push(e.id);
      if (ids.length) await rewriteByIdInPages(deps.stateStore, caseId, ids, carry);
    });
    const superStore = deps.superTimelineStore as Partial<SuperRehomeStore> | undefined;
    if (!superStore?.rehome || !superStore.eventBatches) return;
    if (await rehomeSuperTimeline(superStore as SuperRehomeStore, caseId, ledger))
      deps.onSuperTimeline?.(caseId);
  });
}

/**
 * Host renames, then named-location labels (#4011, #4049), in the settle's order. Call BEFORE the
 * import's rows are stamped or appended: a stored copy must read as they will, or both are kept.
 */
export async function catchUpHostsAndLocations(deps: NameCatchUpDeps, caseId: string): Promise<void> {
  await catchUpRenames(deps, caseId);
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
