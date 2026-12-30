import { huntFieldsOf } from "./huntArtifactFields.js";
import { HUNT_ENTRY_PREFIX } from "./huntEntries.js";
import { buildHostKeyIndex, resolveHostKey } from "./huntHostKey.js";
import { loadHuntJobsSafe } from "./huntFramingLoad.js";
import { recordObservations, type HuntInventory, type InventoryObservation } from "./huntInventory.js";
import { huntSettle, type HuntSettleDeps, type HuntSettleResult } from "./huntSettle.js";
import type { ForensicEvent } from "./stateTypes.js";

/**
 * "Re-grade with current baseline" (#2670) — the ANALYST-PRESSED half of hunt grading, modelled on
 * the Sigma re-grade (#2206). It re-reads this case's own rows from BOTH records — the forensic
 * timeline and the raw record (super-timeline), so rows the gate demoted are included — folds every
 * hunt observation into the inventory, re-pins the case to the client's CURRENT baseline version and
 * re-grades. Deterministic; feeds no AI; never writes promotedAt; changes no imported row.
 *
 * The raw record has a cap (DFIR_SUPERTIMELINE_MAX) and evicts its oldest rows, so a large hunt can
 * lose rows before a re-grade. Inventory observations recorded at import are KEPT (they are facts the
 * import saw), and the result discloses how many host observations the raw record no longer holds:
 * re-importing the hunt is the only way to read those rows again.
 *
 * The raw record may have no cap (#4384), so memory must not grow with it: observations are folded into
 * the (capped) inventory every FOLD_SIZE and dropped, and only forensic row IDs are kept, to skip the
 * raw copy of a row already read. The raw record stores an ID once, so its own IDs need no check.
 */
const FOLD_SIZE = 5_000;

export interface RowBatches {
  forensicTimelineBatches(caseId: string): AsyncIterable<ForensicEvent[]>;
}
export interface RawBatches {
  eventBatches(caseId: string): AsyncIterable<ForensicEvent[]>;
}

export interface HuntRegradeResult extends HuntSettleResult {
  baselineVersion?: number;
  rowsRead: number;
  /** Item × host observations the inventory holds that neither record holds any more. */
  evicted: number;
}

/** How many of `before`'s item × host pairs `now` does not hold. */
function missingPairs(before: HuntInventory, now: HuntInventory): number {
  let missing = 0;
  for (const item of Object.values(before.items)) {
    const hosts = now.items[item.key]?.hosts ?? {};
    for (const host of Object.keys(item.hosts)) if (!Object.hasOwn(hosts, host)) missing++;
  }
  return missing;
}

export async function regradeHuntCase(
  deps: HuntSettleDeps & { rows: RowBatches; raw?: RawBatches },
  caseId: string,
): Promise<HuntRegradeResult> {
  const jobs = await loadHuntJobsSafe(deps, caseId);
  const index = buildHostKeyIndex(jobs, deps.serverSetId?.(caseId) ?? "");
  const renames = (await deps.stateStore.loadOverview(caseId)).hostRenames ?? [];
  const before = (await deps.inventoryStore.load(caseId)).inventory;
  const now = new Date().toISOString();
  let reread: HuntInventory = { ...before, items: {} };
  let merged = before;
  let obs: InventoryObservation[] = [];
  const fold = () => {
    reread = recordObservations(reread, obs, "");
    merged = recordObservations(merged, obs, now);
    obs = [];
  };
  const forensicIds = new Set<string>();
  let rowsRead = 0;
  const take = (batch: readonly ForensicEvent[], forensic: boolean) => {
    for (const e of batch) {
      if (forensicIds.has(e.id) || e.id.startsWith(HUNT_ENTRY_PREFIX)) continue;
      if (forensic) forensicIds.add(e.id);
      rowsRead++;
      const fields = huntFieldsOf(e);
      const host = fields ? resolveHostKey(index, fields.host, renames) : null;
      const artifact = e.artifactName ? { artifact: e.artifactName } : {}; // #2732
      if (fields && host) obs.push({ fields, host, at: e.timestamp, ...artifact });
      if (obs.length >= FOLD_SIZE) fold();
    }
  };
  for await (const b of deps.rows.forensicTimelineBatches(caseId)) take(b, true);
  if (deps.raw) for await (const b of deps.raw.eventBatches(caseId)) take(b, false);
  fold();

  const evicted = missingPairs(before, reread);
  const result = await huntSettle(deps, caseId, [], { useCurrentBaseline: true, replaceInventory: merged });
  const after = await deps.inventoryStore.load(caseId);
  return {
    ...result,
    rowsRead,
    evicted,
    ...(after.baselineVersion !== undefined ? { baselineVersion: after.baselineVersion } : {}),
  };
}
