// Record identities for the whole-file importers whose records carry the provider's own id (#3361 part
// B), shaped like a cloud record's (cloudRecordIdentity.ts) so the case's record ledger is reused as is:
//
//   okta               key  log:okta|<uuid>
//   google-workspace   key  log:google-workspace|<customerId>|<applicationName>|<id.time>|<id.uniqueQualifier>
//   k8s-audit          key  log:k8s-audit|<auditID>|<stage>
//   azure-storage      key  log:azure-storage|<resourceId, else account>|<correlationId>|<operationName>|<time>
//   crowdstrike        key  log:crowdstrike|<aid>|<id>
//                      hash sha256 of the canonical record (CrowdStrike: its fields as text, LogScale's
//                           `@` / `#` metadata left out)
//
// The payload hash tells a true duplicate from a CONFLICT (the same id, a different record): a conflict
// is kept and flagged, never silently collapsed. A record with no usable id falls back to the line
// identity of logRecordIdentity.ts over its canonical form (hash + per-minute occurrence), so two
// identical id-less records in one file stay two records. Pure.

import { createHash } from "node:crypto";
import { canonicalJson, type CloudRecordIdentity } from "./cloudRecordIdentity.js";
import { createLineIdentifier, type LogRecordImporter } from "./logRecordIdentity.js";
import { getCI, getPath, str } from "./siemFieldPick.js";

type Row = Record<string, unknown>;

const sha256 = (text: string): string => createHash("sha256").update(text).digest("hex");
const text = (rec: Row, key: string): string =>
  str(key.includes(".") ? getPath(rec, key) : getCI(rec, key)).trim();

/** One import's identifier: the provider id when the record has one, else its canonical line. */
export type ProviderIdentifier = (
  rec: Row,
  id: string | null,
  timestamp: string,
  payload?: unknown, // what the payload hash covers; the record itself by default
) => CloudRecordIdentity;

export function createProviderIdentifier(importer: LogRecordImporter): ProviderIdentifier {
  const fallback = createLineIdentifier(importer);
  return (rec, id, timestamp, payload = rec) => {
    const canonical = canonicalJson(payload);
    if (!id) return fallback(canonical, timestamp);
    return { key: `log:${importer}|${id}`, payloadHash: sha256(canonical), hashIdentified: false };
  };
}

/** Okta System Log: the event's `uuid`. */
export function oktaRecordId(rec: Row): string | null {
  return text(rec, "uuid") || null;
}

/** Google Workspace activity: tenant + application + id.time + id.uniqueQualifier. */
export function gwsRecordId(rec: Row): string | null {
  const unique = text(rec, "id.uniqueQualifier");
  if (!unique) return null;
  return [text(rec, "id.customerId"), text(rec, "id.applicationName"), text(rec, "id.time"), unique].join(
    "|",
  );
}

/** Kubernetes audit Event: auditID + stage (one request is written once per stage). */
export function k8sRecordId(rec: Row): string | null {
  const auditId = text(rec, "auditID");
  return auditId ? `${auditId}|${text(rec, "stage")}` : null;
}

/**
 * Azure Storage resource log: the request id Azure writes as `correlationId`, qualified with the
 * resource, the operation and the time — the sub-operations of one batch request share the id.
 */
export function azureStorageRecordId(rec: Row): string | null {
  const request = text(rec, "correlationId");
  if (!request) return null;
  // A Log Analytics table row may carry no resource id (#3709): its account name stands in. A
  // diagnostic-settings record keeps its pre-#3709 key, so a re-import after the upgrade still dedups.
  const account = text(rec, "sourceTable") ? text(rec, "properties.accountName") : "";
  const resource = (text(rec, "resourceId") || account).toLowerCase();
  return [resource, request, text(rec, "operationName"), text(rec, "time")].join("|");
}

const isMetaKey = (k: string): boolean => k.startsWith("@") || k.startsWith("#");
const flat = (v: unknown): string => (v !== null && typeof v === "object" ? canonicalJson(v) : str(v));

/** CrowdStrike sensor event: the host (`aid`) + the event's own id (`id`, else LogScale's `@id`). */
export function crowdstrikeRecordId(rec: Row): string | null {
  const id = flat(rec["id"]).trim() || flat(rec["@id"]).trim();
  return id ? `${flat(rec["aid"]).trim()}|${id}` : null;
}

/**
 * What a CrowdStrike record's payload hash covers: its sensor fields as text, without LogScale's own
 * `@` / `#` metadata — so the same event in a CSV and a JSON export, or exported from LogScale on
 * another day, is a duplicate and not a conflict.
 */
export function crowdstrikePayload(rec: Row): Row {
  return Object.fromEntries(
    Object.entries(rec)
      .filter(([k, v]) => !isMetaKey(k) && v !== undefined && v !== null && flat(v) !== "")
      .map(([k, v]) => [k, flat(v)]),
  );
}
