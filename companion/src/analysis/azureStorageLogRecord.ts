// Azure Storage data-plane records, read in either shape they are exported in (#3709):
//
//   - the diagnostic-settings resource log (PT1H.json, #931): camelCase, `category` StorageRead /
//     StorageWrite / StorageDelete, an `identity` object, `properties.accountName`;
//   - the Log Analytics resource-specific table (StorageBlobLogs, StorageFileLogs, StorageQueueLogs,
//     StorageTableLogs): one flat PascalCase row — TimeGenerated, AccountName, OperationName,
//     AuthenticationType, StatusCode, StatusText, Uri, CallerIpAddress, CorrelationId,
//     ResponseBodySize, RequestBodySize, UserAgentHeader, Category, Type.
//
// normalizeStorageRecord() turns a table row into the diagnostic-settings shape, so the importer has
// one mapper and the case's record ledger one identity. A diagnostic-settings record passes through
// unchanged. Pure.
//
// SECURITY: a SAS signature travels in the URI's query string (`sig=`). The importer strips the
// query before a URI reaches any row; maskSas() is the backstop for every other free-text field.

import { getCI, isObject, str } from "./siemFieldPick.js";

type Row = Record<string, unknown>;

const TABLE_RE = /^Storage(?:Blob|File|Queue|Table)Logs$/i;

export const READ_OPS =
  /^(?:getblob|getblobproperties|getblobmetadata|downloadblob|readfile|getfile|queryblobcontents|getentity|querytable|getmessages|peekmessages)$/i;
export const LIST_OPS =
  /^(?:listblobs|listblobsflatsegment|listblobshierarchysegment|listcontainers|listfileshares|listqueues|querytables|querytable)$/i;
// The operations that return object content (a download), as opposed to metadata or a listing.
const DOWNLOAD_OPS = /^(?:getblob|downloadblob|readfile|getfile|queryblobcontents|getentity|getmessages)$/i;

const text = (rec: Row, key: string): string => str(getCI(rec, key)).trim();

/** A Log Analytics storage table row: its `Type`, or the flat account + operation + auth fields. */
export function isStorageTableRow(s: Row): boolean {
  if (TABLE_RE.test(text(s, "Type"))) return true;
  return (
    !!text(s, "AccountName") &&
    !!text(s, "OperationName") &&
    !!text(s, "AuthenticationType") &&
    (!!text(s, "Uri") || !!text(s, "CallerIpAddress"))
  );
}

/** The category a row with none belongs to, by its operation (Azure's own read/write/delete split). */
export function categoryOfOperation(op: string): string {
  if (/^(?:get|list|query|peek|read|download|head)/i.test(op)) return "StorageRead";
  if (/^(?:delete|clear)/i.test(op)) return "StorageDelete";
  return "StorageWrite";
}

export const isDownloadOp = (op: string): boolean => DOWNLOAD_OPS.test(op.trim());
export const isListOp = (op: string): boolean => LIST_OPS.test(op.trim());

/** Replaces any SAS signature value in free text. */
export function maskSas(value: string): string {
  return value.replace(/(\bsig=)[^&\s"']*/gi, "$1[redacted]");
}

const withoutEmpty = (o: Row): Row =>
  Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== null && v !== ""));

/** A table row in the diagnostic-settings shape; any other record unchanged. */
export function normalizeStorageRecord(rec: Row): Row {
  if (!isObject(rec) || !isStorageTableRow(rec)) return rec;
  const op = text(rec, "OperationName");
  const requester = withoutEmpty({
    upn: text(rec, "RequesterUpn"),
    objectId: text(rec, "RequesterObjectId"),
    appId: text(rec, "RequesterAppId"),
    tenantId: text(rec, "RequesterTenantId"),
  });
  return withoutEmpty({
    time: text(rec, "TimeGenerated") || text(rec, "time"),
    resourceId: text(rec, "_ResourceId") || text(rec, "ResourceId"),
    category: text(rec, "Category") || categoryOfOperation(op),
    operationName: op,
    statusCode: text(rec, "StatusCode"),
    statusText: text(rec, "StatusText"),
    callerIpAddress: text(rec, "CallerIpAddress"),
    uri: text(rec, "Uri"),
    correlationId: text(rec, "CorrelationId"),
    identity: withoutEmpty({
      type: text(rec, "AuthenticationType"),
      tokenHash: text(rec, "AuthenticationHash"),
      ...(Object.keys(requester).length ? { requester } : {}),
    }),
    properties: withoutEmpty({
      accountName: text(rec, "AccountName"),
      responseBodySize: text(rec, "ResponseBodySize"),
      requestBodySize: text(rec, "RequestBodySize"),
      userAgentHeader: text(rec, "UserAgentHeader"),
      objectKey: text(rec, "ObjectKey"),
    }),
    // Marks a normalized table row: its ledger id may fall back to the account (providerRecordIdentity.ts).
    sourceTable: text(rec, "Type") || "log-analytics",
  });
}

const MECHANISM_MAP: Record<string, string> = {
  oauth: "oauth",
  kerberos: "kerberos",
  "sas key": "sas",
  sas: "sas",
  "account key": "account-key",
  accountkey: "account-key",
  anonymous: "anonymous",
};

export function normalizeMechanism(rawType: string): string {
  const k = rawType.trim().toLowerCase();
  return MECHANISM_MAP[k] ?? (/sas$/.test(k) ? "sas" : "unknown");
}

/** Strips the query string (SAS signatures live there) and returns container/object from the path only. */
export function containerObjectFromUri(uri: string): { container: string; object: string } {
  const noQuery = (uri ?? "").split("?")[0] ?? "";
  let path = noQuery;
  const hostMatch = /^[a-z]+:\/\/[^/]+(\/.*)?$/i.exec(noQuery);
  if (hostMatch) path = hostMatch[1] ?? "";
  const parts = path.split("/").filter(Boolean);
  if (parts.length === 0) return { container: "", object: "" };
  return { container: parts[0], object: parts.slice(1).join("/") };
}

// Azure's `callerIpAddress` carries a trailing port — "203.0.113.4:1111" for IPv4, or the bracketed
// "[2001:db8::1]:1111" form for IPv6. Naively splitting on the first colon (Codex review, P2)
// truncated every IPv6 address to its first hextet, which `cleanIp` then rejected outright.
export function stripPort(raw: string): string {
  const v = (raw ?? "").trim();
  const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(v);
  if (bracketed) return bracketed[1];
  // A single colon before trailing digits is an IPv4:port suffix; more than one colon with no
  // brackets is a bare (portless) IPv6 address and must be kept whole.
  if ((v.match(/:/g) ?? []).length === 1) return v.split(":")[0];
  return v;
}

/** A whole, non-negative byte count, else null. */
export function byteCount(v: unknown): number | null {
  const s = str(v).trim();
  if (!/^\d{1,15}$/.test(s)) return null;
  return Number(s);
}
