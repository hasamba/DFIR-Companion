// Stable identity for one cloud audit record (#2301), qualified by provider and account, so the
// same record imported twice — a re-upload, or an overlapping export window — is recognised as one.
//
// Each provider's own record id is used where the provider documents one:
//   - CloudTrail: recipientAccountId + eventID
//   - UAL: tenant (OrganizationId) + Id
//   - Graph auditLogRecord: tenant (organizationId) + id
//   - Entra sign-in: tenant + id
//   - GCP: project + timestamp + insertId (Google's own dedup identity; insertId alone is not enough)
//   - Azure Activity: subscription + eventDataId, else correlationId + operationId + eventTimestamp
//   - GuardDuty finding: account + region + Id + UpdatedAt (each update is its own observation)
//   - App Gateway access record: gateway resource id + TransactionId. A WAF record has no id of its
//     own (one transaction carries many rule hits, even of one rule), so it is content-hashed.
//   - Graph request (#3689): RequestId, the same in MicrosoftGraphActivityLogs and GraphAPIAuditEvents
// A record with no usable id is identified by the SHA-256 of its canonical form and flagged
// `hashIdentified`, so the analyst can tell a provider id from a content hash.
//
// `payloadHash` is always the canonical-form SHA-256 of the audit record: two records under one id
// whose payloads differ are a CONFLICT (kept and flagged), never silently collapsed. For UAL the
// audit record is the `AuditData` payload, not the export envelope around it (#2548): Splunk's
// `_bkt` / `_cd` / `_indextime` columns and Search-UnifiedAuditLog's per-page `ResultIndex` /
// `ResultCount` change between exports of the same record and must not make it a conflict. Pure.

import { createHash } from "node:crypto";
import { getCI, getPath, isObject, str } from "./siemFieldPick.js";
import { gcpLogName, isGcpAuditRecord, isGcpLogEntry } from "./gcpLogShape.js";
import { agwFields, agwGateway, agwKindOf, field } from "./appGatewayRecord.js";
import { graphActivityRecordId, graphRequestPayload, readGraphRequest } from "./graphActivityRecord.js";

type Row = Record<string, unknown>;

export type CloudRecordProvider =
  | "cloudtrail"
  | "ual"
  | "graph-audit"
  | "entra-signin"
  | "entra-audit"
  | "gcp"
  | "azure-activity"
  | "guardduty"
  | "azure-app-gateway"
  | "graph-activity";

export interface CloudRecordIdentity {
  key: string; // "<provider>|<account>|<id…>" or "<provider>|sha256:<hex>"
  payloadHash: string; // hex SHA-256 of canonicalJson(record) — for UAL, of its AuditData when present
  hashIdentified: boolean; // true when the record carried no usable provider id
}

/** JSON with every object's keys sorted, recursively — the same record always serialises the same. */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v ?? null)).join(",")}]`;
  if (isObject(value)) {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

const text = (rec: Row, key: string): string =>
  str(key.includes(".") ? getPath(rec, key) : getCI(rec, key)).trim();
const first = (rec: Row, keys: readonly string[]): string => {
  for (const k of keys) {
    const v = text(rec, k);
    if (v) return v;
  }
  return "";
};

/** CloudTrail: recipientAccountId + eventID. */
export function cloudTrailRecordId(rec: Row): string | null {
  const id = text(rec, "eventID");
  return id ? `${text(rec, "recipientAccountId")}|${id}` : null;
}

/** UAL (Search-UnifiedAuditLog / MES): OrganizationId + Id. */
export function ualRecordId(rec: Row): string | null {
  const id = text(rec, "Id");
  return id ? `${text(rec, "OrganizationId")}|${id}` : null;
}

/** Graph auditLogRecord (AuditLogQuery): organizationId + id. */
export function graphAuditRecordId(rec: Row): string | null {
  return ualRecordId(rec);
}

/** Entra sign-in: resource (else home) tenant + id. */
export function entraSignInRecordId(rec: Row): string | null {
  const id = text(rec, "id");
  return id ? `${first(rec, ["resourceTenantId", "homeTenantId", "tenantId", "AADTenantId"])}|${id}` : null;
}

/** Entra directory audit: tenant + id. */
export function entraAuditRecordId(rec: Row): string | null {
  const id = text(rec, "id");
  return id ? `${first(rec, ["tenantId", "AADTenantId"])}|${id}` : null;
}

function gcpProject(rec: Row): string {
  const fromLog = /^projects\/([^/]+)\//.exec(text(rec, "logName"));
  return fromLog?.[1] ?? first(rec, ["resource.labels.project_id"]);
}

/** GCP log entry: project + timestamp + insertId. */
export function gcpRecordId(rec: Row): string | null {
  const insertId = text(rec, "insertId");
  if (!insertId) return null;
  const id = `${gcpProject(rec)}|${text(rec, "timestamp")}|${insertId}`;
  // An ordinary entry (#4305) names its log too: two logs of one project may use the same insertId.
  return isGcpLogEntry(rec) && !isGcpAuditRecord(rec) ? `${id}|${gcpLogName(rec)}` : id;
}

function azureSubscription(rec: Row): string {
  const direct = first(rec, ["subscriptionId", "SubscriptionId"]);
  if (direct) return direct.toLowerCase();
  const fromResource = /\/subscriptions\/([^/]+)/i.exec(first(rec, ["resourceId", "ResourceId"]));
  return (fromResource?.[1] ?? "").toLowerCase();
}

/** Azure Activity: subscription + eventDataId, else correlationId + operationId + eventTimestamp. */
export function azureActivityRecordId(rec: Row): string | null {
  const sub = azureSubscription(rec);
  const eventDataId = first(rec, ["eventDataId", "EventDataId"]);
  if (eventDataId) return `${sub}|${eventDataId}`;
  const correlation = first(rec, ["correlationId", "CorrelationId"]);
  const operation = first(rec, ["operationId", "OperationId"]);
  const time = first(rec, ["eventTimestamp", "EventTimestamp", "time"]);
  return correlation && operation && time ? `${sub}|${correlation}|${operation}|${time}` : null;
}

/** When a GuardDuty finding last changed: UpdatedAt, else CreatedAt — the version half of its key. */
export function guardDutyVersion(rec: Row): string {
  return text(rec, "UpdatedAt") || text(rec, "CreatedAt");
}

/**
 * GuardDuty finding (#2361): account + region + finding id + version. GuardDuty keeps a finding's id
 * while its count and update time move, so an identical re-collect is a duplicate and an updated
 * finding is a new observation — never a false "conflict" under one id.
 */
export function guardDutyRecordId(rec: Row): string | null {
  const id = text(rec, "Id");
  return id ? [text(rec, "AccountId"), text(rec, "Region"), id, guardDutyVersion(rec)].join("|") : null;
}

/** App Gateway (#3692): an access record by gateway + transaction id; a WAF record, or one naming no gateway, is hashed. */
export function appGatewayRecordId(rec: Row): string | null {
  const f = agwFields(rec);
  const txn = field(f, "transactionid").toLowerCase();
  const gateway = agwGateway(f);
  return agwKindOf(f) === "access" && txn && gateway ? `${gateway}|access|${txn}` : null;
}

const ID_OF: Record<CloudRecordProvider, (rec: Row) => string | null> = {
  cloudtrail: cloudTrailRecordId,
  ual: ualRecordId,
  "graph-audit": graphAuditRecordId,
  "entra-signin": entraSignInRecordId,
  "entra-audit": entraAuditRecordId,
  gcp: gcpRecordId,
  "azure-activity": azureActivityRecordId,
  guardduty: guardDutyRecordId,
  "azure-app-gateway": appGatewayRecordId,
  "graph-activity": graphActivityRecordId,
};

/** A UAL row's parsed `AuditData` (object, or a string holding a JSON object); null when absent or unparseable. */
function ualAuditData(rec: Row): Row | null {
  const ad = getCI(rec, "AuditData");
  if (isObject(ad)) return ad;
  if (typeof ad !== "string" || !ad.trim().startsWith("{")) return null;
  try {
    const parsed: unknown = JSON.parse(ad);
    return isObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/** What `payloadHash` covers: for UAL the `AuditData` audit record when present (#2548), else the whole record. */
function payloadOf(provider: CloudRecordProvider, rec: Row): Row {
  // A Graph request (#3689): the fields both tables share, so the same request exported from the
  // other table (or XDR's repeat of it under a new ReportId) is a duplicate, not a conflict. A row
  // with no RequestId is keyed by this hash, so it covers the whole row (time, token, client request
  // id): two requests alike in every shared field hours apart must stay two.
  if (provider === "graph-activity" && graphActivityRecordId(rec))
    return graphRequestPayload(readGraphRequest(rec), text(rec, "RequestUri"));
  return provider === "ual" ? (ualAuditData(rec) ?? rec) : rec;
}

/** The identity of `rec` under `provider`'s id rule, falling back to a flagged content hash. */
export function cloudRecordIdentity(provider: CloudRecordProvider, rec: Row): CloudRecordIdentity {
  const payloadHash = sha256(canonicalJson(payloadOf(provider, rec)));
  const id = ID_OF[provider](rec);
  return id
    ? { key: `${provider}|${id}`, payloadHash, hashIdentified: false }
    : { key: `${provider}|sha256:${payloadHash}`, payloadHash, hashIdentified: true };
}

// A Graph auditLogRecord spells its fields in camelCase and carries `auditLogRecordType` /
// `auditData`; a UAL record (Search-UnifiedAuditLog, MES) carries `RecordType` / `Workload`.
function isGraphAuditRecord(rec: Row): boolean {
  return "auditLogRecordType" in rec || ("auditData" in rec && "id" in rec && !("Id" in rec));
}

/** The provider of an M365 record by the kind m365Import.ts classified it as. */
export function m365RecordProvider(kind: string, rec: Row): CloudRecordProvider {
  if (kind === "signin" || kind === "spsignin") return "entra-signin";
  if (kind === "audit") return "entra-audit";
  return isGraphAuditRecord(rec) ? "graph-audit" : "ual";
}

/** The provider of a GCP-audit / Azure-Activity record, by the same shape cloudActivityImport.ts routes on. */
export function cloudActivityRecordProvider(rec: Row): CloudRecordProvider {
  const gcp =
    !!getCI(rec, "protoPayload") ||
    !!getCI(rec, "insertId") ||
    /cloudaudit/i.test(text(rec, "logName")) ||
    isGcpLogEntry(rec);
  return gcp ? "gcp" : "azure-activity";
}
