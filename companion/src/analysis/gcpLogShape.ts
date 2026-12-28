// What kind of Google Cloud Logging entry a record is, read from its envelope (#4305). Every reader asks here
// (detection, the mapper, the record identity), so none of them can disagree about one record. Pure.

import { getCI, getPath, isObject, str } from "./siemFieldPick.js";

type Row = Record<string, unknown>;

const LOG_NAME = /^(?:projects|folders|organizations|billingAccounts)\/[^/]+\/logs\/(.+)$/i;
const AUDIT_LOG = /cloudaudit/i;
const AUDIT_TYPE = /google\.cloud\.audit\.AuditLog$/;

/** The log name with its `%2F` read as a slash. */
export const gcpLogName = (rec: Row): string => str(getCI(rec, "logName")).replace(/%2F/gi, "/").trim();
/** A log name as Google Cloud writes it, not another product's path. Takes what `gcpLogName` returns. */
export const isGcpLogName = (name: string): boolean => LOG_NAME.test(name);
export const gcpResourceType = (rec: Row): string => str(getPath(rec, "resource.type")).trim();

const PAYLOAD_KEYS = ["textPayload", "jsonPayload", "protoPayload", "httpRequest"];

/** Google exports some entries with an envelope and nothing logged (#4328). A payload of an unknown kind is not that. */
export const hasNoGcpPayload = (rec: Row): boolean => PAYLOAD_KEYS.every((k) => getCI(rec, k) == null);

/** The envelope of Cloud Logging: a log name, a monitored resource and something logged, or a dated or numbered entry with nothing in it. */
export function isGcpLogEntry(rec: Row): boolean {
  if (!isGcpLogName(gcpLogName(rec)) || !gcpResourceType(rec)) return false;
  if (hasNoGcpPayload(rec))
    return ["timestamp", "receiveTimestamp", "insertId"].some((k) => !!str(getCI(rec, k)).trim());
  return (
    typeof getCI(rec, "textPayload") === "string" ||
    ["jsonPayload", "protoPayload", "httpRequest"].some((k) => isObject(getCI(rec, k)))
  );
}

/** A Cloud Audit record. One with no `@type` (a cut-down export) still counts; another service's payload does not. */
export function isGcpAuditRecord(rec: Row): boolean {
  if (AUDIT_LOG.test(gcpLogName(rec))) return true;
  const pp = getCI(rec, "protoPayload");
  if (!pp) return false;
  const type = isObject(pp) ? str(getCI(pp, "@type")).trim() : "";
  return !type || AUDIT_TYPE.test(type);
}
