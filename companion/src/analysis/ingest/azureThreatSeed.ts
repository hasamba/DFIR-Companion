// The threat addresses an Azure traffic analytics import is seeded with (#3724): the NTAIpDetails threat
// rows the case already holds, so a flow file imported after its threat file is graded exactly as if
// both were in one upload — before the event cap and the severity floor can drop it.
//
// Forensic timeline only. Threat rows are graded Low or above, so they live there; one the floor or an
// analyst removed is not held and is not used, which keeps both import orders on the same evidence.
// The read is a stored-JSON prefilter on the block name, at most THREAT_SEED_ROWS rows, every row
// re-checked by its block (azureThreatMerge.ts threatIntelOf).

import type { ForensicEvent } from "../stateTypes.js";
import type { EntityPage, EntityQuery } from "../stateStore.js";
import { addThreatLabel, threatIntelOf } from "../azureThreatMerge.js";

export const THREAT_SEED_ROWS = 5_000;
const PAGE_ROWS = 500;

export interface ThreatSeedDeps {
  queryForensicTimeline(caseId: string, q: EntityQuery): Promise<EntityPage<ForensicEvent>>;
}

export interface ThreatSeed {
  threats: Map<string, string>;
  /** The read stopped at THREAT_SEED_ROWS rows. */
  truncated: boolean;
}

export async function seedKnownThreats(deps: ThreatSeedDeps, caseId: string): Promise<ThreatSeed> {
  const threats = new Map<string, string>();
  let cursor: number | undefined;
  for (let read = 0; read < THREAT_SEED_ROWS;) {
    const page = await deps.queryForensicTimeline(caseId, {
      searchLike: '%"azureThreatIntel"%',
      searchPrefilter: true,
      limit: Math.min(PAGE_ROWS, THREAT_SEED_ROWS - read),
      includeTotal: false,
      ...(cursor !== undefined ? { cursor } : {}),
    });
    read += page.entities.length;
    for (const e of page.entities) {
      const t = threatIntelOf(e);
      if (t) addThreatLabel(threats, t.ip, t.label);
    }
    if (page.nextCursor === null || !page.entities.length) return { threats, truncated: false };
    cursor = page.nextCursor;
  }
  return { threats, truncated: true };
}

/** The import note's clause for a seed the row cap stopped. */
export function threatSeedNote(seed: ThreatSeed): string {
  return seed.truncated
    ? `; the lookup of threat addresses already in the case stopped after ${THREAT_SEED_ROWS} rows`
    : "";
}
