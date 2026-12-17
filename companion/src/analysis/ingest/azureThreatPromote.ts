// The Azure traffic analytics threat join, threat-file-second order (#3724, user decision on the issue).
//
// A flow graded Info in its own upload was demoted to the super-timeline, so the merge-chain pass
// (azureThreatMerge.ts) can never raise it. When an NTAIpDetails file later marks one of its addresses,
// this looks the flow up in the super-timeline and puts it into the import's forensic delta, raised by
// the same rule as one upload (Allowed -> High, Denied -> Low), with a note that says it was promoted.
//
// This is a DELIBERATE, DOCUMENTED EXCEPTION to "nothing automatic reads the raw record"
// (ARCHITECTURE.md → "The forensic / super-timeline boundary"; forensicBoundary.test.ts enforces it),
// the same shape as the S3 precursor promotion (cloudPrecursorPromote.ts). It stays narrow:
//   - it runs only for the threat rows this import puts into the forensic timeline (after the
//     ledger's dedup and the severity floor), keyed by their address — an IP only, at most
//     THREAT_IPS_MAX per import;
//   - it reads only through the super-timeline's lean prefiltered batch reader on that address (a keyset
//     scan whose stored-JSON prefilter runs in SQL: no counts, no facets), at most THREAT_SCAN_ROWS
//     candidate rows per address, and keeps only rows whose importer-stamped envelope says they are an
//     open traffic analytics flow with that exact source or destination address;
//   - it promotes at most THREAT_PROMOTE_MAX rows, allowed (High) before denied (Low), earliest first,
//     and the import's case timeline note says how many it promoted, how many it left, and when a cap
//     stopped the lookup;
//   - no AI is involved. The model sees a promoted row only once it is in the forensic timeline.

import { isIP } from "node:net";
import type { ForensicEvent } from "../stateTypes.js";
import { SEVERITY_RANK } from "../stateTypes.js";
import { flowAddresses, raiseTrafficFlow, threatAddresses } from "../azureThreatMerge.js";

export const THREAT_PROMOTE_MAX = 200;
export const THREAT_IPS_MAX = 50;
export const THREAT_SCAN_ROWS = 5_000;

export interface ThreatPromoteDeps {
  superTimeline?: { eventBatchesWithText(caseId: string, term: string): AsyncIterable<ForensicEvent[]> };
  forensic: { hasForensicEventIds(caseId: string, ids: readonly string[]): Promise<Set<string>> };
}

/** A promoted row, in the shape an importer delta carries. */
export type PromotedFlow = ForensicEvent & { sources: string[]; mitreTechniques: string[] };

export interface ThreatPromotion {
  events: PromotedFlow[];
  /** Every matching open flow found and not already held, promoted or not. */
  found: number;
  /** Threat addresses past THREAT_IPS_MAX, never looked up. */
  ipsSkipped: number;
  /** An address's scan stopped at THREAT_SCAN_ROWS (so `found` is a floor). */
  scanTruncated: boolean;
}

const NONE: ThreatPromotion = { events: [], found: 0, ipsSkipped: 0, scanTruncated: false };

/** The super-timeline flows `ip` joins, raised — the one raw-record read. Stops when the import is cancelled. */
async function superFlows(
  store: NonNullable<ThreatPromoteDeps["superTimeline"]>,
  caseId: string,
  ip: string,
  threats: ReadonlyMap<string, string>,
  signal?: AbortSignal,
): Promise<{ rows: ForensicEvent[]; truncated: boolean }> {
  const rows: ForensicEvent[] = [];
  let read = 0;
  for await (const batch of store.eventBatchesWithText(caseId, ip)) {
    for (const e of batch) {
      if (read++ >= THREAT_SCAN_ROWS) return { rows, truncated: true };
      // The prefilter over-returns (203.0.113.9 also finds 203.0.113.90): the address must be exact.
      if (!flowAddresses(e).includes(ip)) continue;
      const raised = raiseTrafficFlow(e, threats, "promoted");
      if (raised) rows.push(raised);
    }
    if (signal?.aborted) break;
  }
  return { rows, truncated: false };
}

const byPriority = (a: ForensicEvent, b: ForensicEvent): number =>
  SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
  Date.parse(a.timestamp) - Date.parse(b.timestamp) ||
  a.id.localeCompare(b.id);

/**
 * The super-timeline flows the threat rows of this import (`threatRows`: the rows entering the forensic
 * timeline) make threat traffic, raised and capped, never one the forensic timeline already holds.
 */
export async function promoteThreatFlows(
  deps: ThreatPromoteDeps,
  caseId: string,
  threatRows: readonly Pick<ForensicEvent, "canonical">[],
  signal?: AbortSignal,
): Promise<ThreatPromotion> {
  const store = deps.superTimeline;
  const threats = threatAddresses(threatRows);
  if (!store || !threats.size) return NONE;
  const ips = [...threats.keys()].filter((ip) => isIP(ip)).sort();
  const looked = ips.slice(0, THREAT_IPS_MAX);
  const found = new Map<string, ForensicEvent>();
  let scanTruncated = false;
  for (const ip of looked) {
    if (signal?.aborted) break;
    const scan = await superFlows(store, caseId, ip, threats, signal);
    scanTruncated ||= scan.truncated;
    for (const e of scan.rows) if (!found.has(e.id)) found.set(e.id, e);
  }
  const limits = { ipsSkipped: ips.length - looked.length, scanTruncated };
  if (!found.size) return { ...NONE, ...limits };
  const held = await deps.forensic.hasForensicEventIds(caseId, [...found.keys()]);
  const fresh = [...found.values()].filter((e) => !held.has(e.id)).sort(byPriority);
  const events = fresh.slice(0, THREAT_PROMOTE_MAX).map((e) => ({
    ...e,
    sources: e.sources?.length ? e.sources : ["Azure traffic analytics"],
    mitreTechniques: e.mitreTechniques ?? [],
  }));
  return { events, found: fresh.length, ...limits };
}

/** The import's case timeline clause: what was promoted, and every bound that stopped the lookup. */
export function threatPromotionNote(p: ThreatPromotion): string {
  const left = p.found - p.events.length;
  const more = p.scanTruncated ? " at least" : "";
  const parts = [
    p.events.length
      ? `${p.events.length} earlier flow(s) to or from a threat address promoted from the super-timeline ` +
        `(allowed High, denied Low)` +
        (left > 0
          ? `,${more} ${left} more not promoted (cap ${THREAT_PROMOTE_MAX}; search the address in the ` +
            `super-timeline to see them)`
          : "")
      : "",
    p.ipsSkipped
      ? `threat flow lookup skipped ${p.ipsSkipped} address(es) (cap ${THREAT_IPS_MAX} per import)`
      : "",
    p.scanTruncated
      ? `threat flow lookup stopped after ${THREAT_SCAN_ROWS} super-timeline rows for an address`
      : "",
  ].filter(Boolean);
  return parts.length ? `; ${parts.join("; ")}` : "";
}
