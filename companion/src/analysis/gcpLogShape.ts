// What kind of Google Cloud Logging entry a record is, read from its envelope (#4305). Every reader asks here
// (detection, the mapper, the record identity), so none of them can disagree about one record. Pure.

import { getCI, getPath, isObject, str } from "./siemFieldPick.js";

type Row = Record<string, unknown>;

const LOG_NAME = /^(?:projects|folders|organizations|billingAccounts)\/[^/]+\/logs\/(.+)$/i;
const AUDIT_LOG = /cloudaudit/i;
const AUDIT_TYPE = /google\.cloud\.audit\.AuditLog$/;

/** The log name with its `%2F` read as a slash. */
export const gcpLogName = (rec: Row): string => str(getCI(rec, "logName")).replace(/%2F/gi, "/").trim();
export const gcpResourceType = (rec: Row): string => str(getPath(rec, "resource.type")).trim();

/** The envelope of Cloud Logging: a log name, a monitored resource and something logged. */
export function isGcpLogEntry(rec: Row): boolean {
  return (
    LOG_NAME.test(gcpLogName(rec)) &&
    !!gcpResourceType(rec) &&
    (typeof getCI(rec, "textPayload") === "string" ||
      ["jsonPayload", "protoPayload", "httpRequest"].some((k) => isObject(getCI(rec, k))))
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
