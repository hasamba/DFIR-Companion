// The Azure traffic analytics threat join across uploads (#3724).
//
// In one upload the importer grades a flow to or from an NTAIpDetails threat address: Allowed -> High,
// Denied -> Low (azureTrafficAnalytics.ts, azureTrafficGrade.ts). A Log Analytics export puts the two
// tables in separate files, so the same rule has to hold whichever file arrives second:
//   - flows second: the importer is seeded with the threat rows the case holds
//     (ingest/azureThreatSeed.ts), so the flow is graded before the event cap and the severity floor;
//   - threat file second, flow in the forensic timeline: this merge-chain pass raises it;
//   - threat file second, flow demoted to the super-timeline: the documented, bounded promotion in
//     ingest/azureThreatPromote.ts raises it with the same helper.
//
// Both sides are read from importer-stamped envelope blocks (canonicalAzureThreat.ts) and the flow's own
// envelope addresses, never from description text. A flow is "open" until a threat verdict has graded
// it (its block then carries the label), so the pass is idempotent. Only raises; every reason kept.
// When both addresses are marked, the source address's label wins (the importer's order). Threat rows
// imported before #3724 carry no block and are not joined; flows imported before it count as open and
// read allow/deny from the envelope action. Per-row: the incremental merge holds every threat row and
// every open flow row (mergeIndex.ts).

import { isIP } from "node:net";
import { appendDerivedNote } from "./derivedNote.js";
import { worstSeverity, type ForensicEvent, type Severity } from "./stateTypes.js";
import type { AzureThreatScope } from "./canonicalAzureThreat.js";

/** The registered note name (derivedNote.ts). */
export const THREAT_ADDRESS_MARKER = "[threat address:";
/** The traffic analytics importer's producer name (azureTrafficAnalytics.ts AZURE_TRAFFIC_FORMAT). */
export const AZURE_TRAFFIC_IMPORTER = "azure-traffic-analytics";

/** Whether a flow status counts as allowed for the threat rule (anything else grades as denied). */
export const isAllowedStatus = (status: string): boolean => /^allowed$/i.test(status);

/** The threat rule's grade and reason, shared by the import (azureTrafficGrade.ts) and this join (#3724). */
export function threatGrade(allowed: boolean, label: string): { severity: Severity; reason: string } {
  return {
    severity: allowed ? "High" : "Low",
    reason: `${allowed ? "allowed" : "denied"} traffic with an address marked ${label}`,
  };
}

const SCOPE_TEXT: Record<Exclude<AzureThreatScope, "upload">, string> = {
  case: "the threat address came from a separate upload",
  promoted:
    "the threat address came from a separate upload; promoted from the super-timeline when it arrived",
};

/** A traffic analytics flow row (by its envelope, so flows imported before #3724 count too). */
export function isTrafficFlow(e: Pick<ForensicEvent, "canonical">): boolean {
  const c = e.canonical;
  return c?.producer?.importer === AZURE_TRAFFIC_IMPORTER && c.event?.type === "flow";
}

/** A flow no threat verdict has graded yet. */
export function isOpenTrafficFlow(e: Pick<ForensicEvent, "canonical" | "description">): boolean {
  return (
    isTrafficFlow(e) &&
    !e.canonical?.azureThreatFlow?.label &&
    !(e.description ?? "").includes(THREAT_ADDRESS_MARKER)
  );
}

/** A threat-marked address row's address and label, or null. */
export function threatIntelOf(e: Pick<ForensicEvent, "canonical">): { ip: string; label: string } | null {
  const b = e.canonical?.azureThreatIntel;
  return b && isIP(b.ip) && b.label ? { ip: b.ip, label: b.label } : null;
}

/** The flow's two addresses, source first. */
export function flowAddresses(e: Pick<ForensicEvent, "canonical">): string[] {
  const n = e.canonical?.network;
  return [n?.source?.address, n?.destination?.address].filter((a): a is string => !!a);
}

/** The label a flow joins to: its source address's, else its destination's. */
export function flowThreatLabel(
  e: Pick<ForensicEvent, "canonical">,
  threats: ReadonlyMap<string, string>,
): string | undefined {
  for (const a of flowAddresses(e)) {
    const label = threats.get(a);
    if (label) return label;
  }
  return undefined;
}

const flowAllowed = (e: Pick<ForensicEvent, "canonical">): boolean =>
  e.canonical?.azureThreatFlow?.allowed ?? e.canonical?.event?.action === "allow";

/** The flow raised by a threat verdict from another upload, or null when it does not join. */
export function raiseTrafficFlow(
  e: ForensicEvent,
  threats: ReadonlyMap<string, string>,
  scope: Exclude<AzureThreatScope, "upload">,
): ForensicEvent | null {
  if (!isOpenTrafficFlow(e)) return null;
  const label = flowThreatLabel(e, threats);
  if (!label || !e.canonical) return null;
  const allowed = flowAllowed(e);
  const grade = threatGrade(allowed, label);
  return {
    ...e,
    severity: worstSeverity(e.severity, grade.severity),
    description: appendDerivedNote(
      e.description,
      THREAT_ADDRESS_MARKER,
      `${grade.reason} — ${SCOPE_TEXT[scope]}`,
    ),
    canonical: { ...e.canonical, azureThreatFlow: { allowed, label, scope } },
  };
}

/** `map` with `label` for `ip`; an address marked twice keeps the label that sorts first (any row order). */
export function addThreatLabel(map: Map<string, string>, ip: string, label: string): void {
  const cur = map.get(ip);
  if (cur === undefined || label < cur) map.set(ip, label);
}

/** Every threat address the rows hold. */
export function threatAddresses(events: readonly Pick<ForensicEvent, "canonical">[]): Map<string, string> {
  const out = new Map<string, string>();
  for (const e of events) {
    const t = threatIntelOf(e);
    if (t) addThreatLabel(out, t.ip, t.label);
  }
  return out;
}

/** The merge-chain pass: raise every open flow to or from a threat address the case holds. */
export function raiseCaseTrafficThreats(events: readonly ForensicEvent[]): ForensicEvent[] {
  const threats = threatAddresses(events);
  if (!threats.size) return [...events];
  return events.map((e) => raiseTrafficFlow(e, threats, "case") ?? e);
}
