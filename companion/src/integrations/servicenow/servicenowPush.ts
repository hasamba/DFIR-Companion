// Orchestrates a Companion finding → ServiceNow incident push. Re-push is idempotent by
// remembering the created incident number per (caseId, findingId).

import { getEffectiveSeverity, type Finding } from "../../analysis/stateTypes.js";
import {
  ServiceNowApiError,
  type ServiceNowClientLike,
  type ServiceNowIncidentRef,
} from "./servicenowClient.js";
import { ticketSeverityLines } from "../ticketSeverity.js";

export interface ServiceNowPushInput {
  caseId: string;
  finding: Finding;
  caller?: string;
  category?: string;
  subcategory?: string;
}

export interface ServiceNowPushResult {
  created: boolean;
  updated: boolean;
  incident: ServiceNowIncidentRef;
  warnings: string[];
}

export interface ServiceNowExportStoreLike {
  load(
    caseId: string,
  ): Promise<{ incidentRefs: Record<string, ServiceNowIncidentRef>; lastExportedAt: string }>;
  save(caseId: string, refs: Record<string, ServiceNowIncidentRef>): Promise<void>;
}

// Info maps to 3 rather than nothing (#3199): an omitted urgency/impact would leave an already-open
// incident at its old, higher values on re-push. A dismissed finding counts as Info.
function snowUrgency(severity: string): number | undefined {
  switch (severity.toLowerCase()) {
    case "critical":
      return 1;
    case "high":
      return 1;
    case "medium":
      return 2;
    case "low":
    case "info":
      return 3;
    default:
      return undefined;
  }
}

function snowImpact(severity: string): number | undefined {
  switch (severity.toLowerCase()) {
    case "critical":
      return 1;
    case "high":
      return 1;
    case "medium":
      return 2;
    case "low":
    case "info":
      return 3;
    default:
      return undefined;
  }
}

function shortDescription(caseId: string, finding: Finding): string {
  return `[DFIR ${caseId}] ${finding.title}`.slice(0, 160);
}

function description(finding: Finding, _caseId: string): string {
  const lines = [
    `Finding ID: ${finding.id}`,
    ...ticketSeverityLines(finding),
    `Confidence: ${finding.confidence ?? "unknown"}`,
    `MITRE: ${finding.mitreTechniques.join(", ") || "none"}`,
    `IOCs: ${finding.relatedIocs.join(", ") || "none"}`,
    "",
    finding.description,
  ];
  return lines.join("\n");
}

// Update the remembered incident, or answer null when ServiceNow says it is gone (#3792): a deleted
// incident answers 404 on every retry, so the finding could never be pushed again. Every other
// failure still throws.
async function updateUnlessGone(
  client: ServiceNowClientLike,
  sysId: string,
  body: Parameters<ServiceNowClientLike["updateIncident"]>[1],
): Promise<ServiceNowIncidentRef | null> {
  try {
    return await client.updateIncident(sysId, body);
  } catch (err) {
    if (err instanceof ServiceNowApiError && err.kind === "notfound") return null;
    throw err;
  }
}

export async function pushFindingToServiceNow(
  client: ServiceNowClientLike,
  store: ServiceNowExportStoreLike,
  input: ServiceNowPushInput,
): Promise<ServiceNowPushResult> {
  const warnings: string[] = [];
  const existing = await store.load(input.caseId);
  const previous = existing.incidentRefs[input.finding.id];

  await client.me();

  const body = {
    shortDescription: shortDescription(input.caseId, input.finding),
    description: description(input.finding, input.caseId),
    urgency: snowUrgency(getEffectiveSeverity(input.finding)),
    impact: snowImpact(getEffectiveSeverity(input.finding)),
    caller: input.caller,
    category: input.category,
    subcategory: input.subcategory,
  };

  // Re-push UPDATES the incident we opened for this finding (by remembered sys_id) instead of
  // opening a duplicate — the same contract as the ClickUp playbook push.
  if (previous?.id) {
    const ref = await updateUnlessGone(client, previous.id, body);
    if (ref) {
      const incident: ServiceNowIncidentRef = {
        id: ref.id || previous.id,
        number: ref.number || previous.number,
        url: ref.url ?? previous.url,
      };
      await store.save(input.caseId, { ...existing.incidentRefs, [input.finding.id]: incident });
      return { created: false, updated: true, incident, warnings };
    }
  }

  const incident = await client.createIncident(body);
  if (previous?.id) {
    const old = previous.number || previous.id;
    warnings.push(
      `${old} no longer exists in ServiceNow (deleted or not visible); opened ${incident.number || incident.id} instead`,
    );
  }
  await store.save(input.caseId, { ...existing.incidentRefs, [input.finding.id]: incident });
  return { created: true, updated: false, incident, warnings };
}

export interface ServiceNowBulkPushInput {
  caseId: string;
  findings: Finding[];
  caller?: string;
  category?: string;
  subcategory?: string;
}

export interface ServiceNowBulkPushResult {
  created: number;
  updated: number;
  skipped: number;
  incidents: Array<ServiceNowIncidentRef & { findingId: string }>;
  incidentUrl?: string; // first incident url, for an "Open in ServiceNow" link on the batch
  warnings: string[];
}

// Push a batch of findings, one incident each. Sequential on purpose: every push loads and rewrites
// the same per-case export store, so overlapping writes would lose sys_ids. A finding the API
// refuses is counted as skipped with the reason kept — the batch never aborts on one bad ticket,
// the same contract as the ClickUp playbook push.
export async function pushFindingsToServiceNow(
  client: ServiceNowClientLike,
  store: ServiceNowExportStoreLike,
  input: ServiceNowBulkPushInput,
): Promise<ServiceNowBulkPushResult> {
  const warnings: string[] = [];
  const incidents: Array<ServiceNowIncidentRef & { findingId: string }> = [];
  let created = 0,
    updated = 0,
    skipped = 0;
  let incidentUrl: string | undefined;

  for (const finding of input.findings) {
    try {
      const result = await pushFindingToServiceNow(client, store, {
        caseId: input.caseId,
        finding,
        caller: input.caller,
        category: input.category,
        subcategory: input.subcategory,
      });
      if (result.created) created += 1;
      else updated += 1;
      incidents.push({ ...result.incident, findingId: finding.id });
      incidentUrl ??= result.incident.url;
      warnings.push(...result.warnings);
    } catch (err) {
      skipped += 1;
      warnings.push(`finding "${finding.title}": ${(err as Error).message}`);
    }
  }

  return { created, updated, skipped, incidents, incidentUrl, warnings };
}
