// Grading and wording of one Azure traffic analytics flow group (#3693; the rules are listed in
// azureTrafficAnalytics.ts). Pure, deterministic, NO AI call.

import { SEVERITY_RANK, type Severity } from "./stateTypes.js";
import { boundedTextTo, stripNoteBrackets } from "./aggKey.js";
import type { SiemEvent } from "./siemImport.js";
import type { FlowPair, FlowRowFields } from "./azureTrafficRows.js";
import { isAllowedStatus, threatGrade } from "./azureThreatMerge.js";
import type { RowPreGrader } from "./importPreGradeScope.js";

export { isAllowedStatus };

const GIB = 1024 ** 3;
const MIB = 1024 ** 2;
/** Bytes leaving the workload to an external peer in one group (one flow tuple, one UTC day). */
export const EXTERNAL_HIGH_BYTES = GIB;
export const EXTERNAL_MEDIUM_BYTES = 100 * MIB;
/** The same to an Azure-owned public address (a storage account is a common exfil target, and a backup). */
export const AZURE_PUBLIC_MEDIUM_BYTES = GIB;

/** Threat types whose indicator alone is Medium; every other threat type is Low. */
const SERIOUS_THREATS = /^(c2|malware|phishing)$/i;

export interface GroupFacts {
  fields: FlowRowFields;
  /** The threat verdict that applies to the group ("" when none). */
  threat: string;
  /** Bytes that left the workload (private side) toward a public peer, summed over the group. */
  leaving: number;
  /** Capture point + flow tuple + direction + day: the denied-then-allowed key. */
  pairKey: string;
  /** The group's address pair (every pair of a group has the same two addresses): the fleet key (#3829). */
  pair?: FlowPair;
}

/** What the volume rule needs to know about the group's host and destination when they form a fleet. */
export interface FleetContext {
  senders: number;
  egressHosts: number;
  /** This host's bytes to the address that day, over all its groups. */
  hostBytes: number;
  /** The median of the other senders' bytes. */
  othersMedian: number;
  standout: boolean;
}

export interface Grade {
  severity: Severity;
  reasons: string[];
}

export function threatSeverity(threatType: string): Severity {
  return SERIOUS_THREATS.test(threatType.trim()) ? "Medium" : "Low";
}

/** A byte count in binary units, one decimal (an analyst reads "27.3 GiB", not 29312345678). */
export function formatBytes(n: number): string {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u++;
  }
  return u === 0 ? `${n} B` : `${v.toFixed(1)} ${units[u]}`;
}

const worse = (a: Severity, b: Severity): Severity => (SEVERITY_RANK[b] < SEVERITY_RANK[a] ? b : a);

/**
 * The volume rule for a group whose host is one of a fleet's senders (#3829, azureTrafficFleet.ts): Low,
 * unless the host stands out — then the ordinary grade with the reason why it stood out (never raised).
 */
function fleetGrade(
  ordinary: { severity: Severity; reason: string },
  fleet: FleetContext,
): { severity: Severity; reason: string } {
  if (fleet.standout) {
    const factor = fleet.othersMedian > 0 ? (fleet.hostBytes / fleet.othersMedian).toFixed(1) : "many";
    return {
      severity: ordinary.severity,
      reason:
        `${ordinary.reason}; this host sent ${formatBytes(fleet.hostBytes)} to it, ${factor}x the median ` +
        `of the ${fleet.senders - 1} other hosts sending to the same address`,
    };
  }
  return {
    severity: "Low",
    reason:
      `${ordinary.reason}, but ${fleet.senders} of ${fleet.egressHosts} hosts sent 100 MiB or more to this ` +
      `address that day: a fleet pattern (log shipping, backup, evidence collection), see the fleet summary row`,
  };
}

function volumeGrade(facts: GroupFacts, fleet?: FleetContext): { severity: Severity; reason: string } | null {
  const azure = /^azurepublic$/i.test(facts.fields.flowType);
  const amount = formatBytes(facts.leaving);
  if (azure) {
    return facts.leaving >= AZURE_PUBLIC_MEDIUM_BYTES
      ? {
          severity: "Medium",
          reason: `${amount} left the workload to an Azure-owned public address in one day`,
        }
      : null;
  }
  const reason = `${amount} left the workload to an external address in one day`;
  const ordinary =
    facts.leaving >= EXTERNAL_HIGH_BYTES
      ? { severity: "High" as const, reason }
      : facts.leaving >= EXTERNAL_MEDIUM_BYTES
        ? { severity: "Medium" as const, reason }
        : null;
  return ordinary && fleet ? fleetGrade(ordinary, fleet) : ordinary;
}

/** The group's grade: the highest applicable rule wins; every applicable reason is kept. */
export function gradeFlowGroup(facts: GroupFacts, deniedBefore: boolean, fleet?: FleetContext): Grade {
  let severity: Severity = "Info";
  const reasons: string[] = [];
  if (facts.threat) {
    const threat = threatGrade(isAllowedStatus(facts.fields.status), facts.threat);
    severity = worse(severity, threat.severity);
    reasons.push(threat.reason);
  }
  const volume = volumeGrade(facts, fleet);
  if (volume) {
    severity = worse(severity, volume.severity);
    reasons.push(volume.reason);
  }
  if (deniedBefore) {
    severity = worse(severity, "Medium");
    reasons.push("allowed after the same flow was denied earlier that day");
  }
  return { severity, reasons };
}

const named = (ip: string | undefined, vm: string): string =>
  `${ip ?? "?"}${vm ? ` (VM ${stripNoteBrackets(vm)})` : ""}`;

/** The group's row text, from its totals (the aggregator keeps only the first row's text). */
export function describeFlowGroup(e: SiemEvent, facts: GroupFacts, reasons: string[]): string {
  const f = facts.fields;
  const dst = `${named(e.dstIp, f.destVm)}${f.port ? ` port ${f.port}` : ""}`;
  const count = e.count ?? 1;
  const span =
    e.endTimestamp && e.endTimestamp !== e.timestamp ? `${e.timestamp} to ${e.endTimestamp}` : e.timestamp;
  const sent = e.transfer?.sent;
  const received = e.transfer?.received;
  const bytes =
    sent !== undefined || received !== undefined
      ? `; ${formatBytes(sent ?? 0)} source to destination, ${formatBytes(received ?? 0)} back`
      : "";
  const rule = f.rule ? ` by rule ${stripNoteBrackets(f.rule)}` : "";
  const text =
    `Azure traffic analytics flow: ${named(e.srcIp, f.srcVm)} -> ${dst}` +
    `${f.protocol ? ` (${f.protocol})` : ""}, ${stripNoteBrackets(f.flowType || "unknown flow type")}` +
    `${f.direction ? `, ${stripNoteBrackets(f.direction).toLowerCase()}` : ""}, ` +
    `${stripNoteBrackets(f.status || "unknown status").toLowerCase()}${rule}` +
    (f.mac ? `, seen at NIC ${stripNoteBrackets(f.mac)}` : "") +
    `; ${count} observation(s), ${span}${bytes}` +
    (reasons.length ? `. Graded: ${reasons.join("; ")}` : "");
  return boundedTextTo(text, 600);
}

/**
 * The finished row with the tagger's severity rules applied (#3753), BEFORE the importer's cut reads its
 * grade. The rows reach here ungraded by the shared aggregator (its pre-grade is off for this importer):
 * a flow is graded once, from the importer's own grade and on its final text, as the settle tagger will
 * read it. Raise-only, so the result is the higher of the two grades; `taggerRaisedFrom` is the own grade
 * when a rule raised it, and absent otherwise (set-or-clear: never a stale marker).
 */
export function preGradeRow(e: SiemEvent, grader: RowPreGrader | undefined): SiemEvent {
  const { taggerRaisedFrom: _stale, ...own } = e;
  if (!grader) return own;
  const graded = grader.gradeOne({
    timestamp: e.timestamp,
    description: e.description,
    severity: e.severity,
    mitre: e.mitreTechniques,
    aggKey: e.aggKey ?? "",
    ...(e.origin ? { origin: e.origin } : {}),
    ...(e.canonical ? { canonical: e.canonical } : {}),
    ...(e.sources ? { sources: e.sources } : {}),
    ...(e.asset ? { asset: e.asset } : {}),
    ...(e.srcIp ? { srcIp: e.srcIp } : {}),
    ...(e.dstIp ? { dstIp: e.dstIp } : {}),
    ...(e.port !== undefined ? { port: e.port } : {}),
  });
  if (graded.severity === e.severity) return own;
  return {
    ...own,
    severity: graded.severity,
    mitreTechniques: graded.mitre,
    taggerRaisedFrom: e.severity,
  };
}
