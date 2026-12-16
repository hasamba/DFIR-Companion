// Microsoft Graph request logs (#3689): one shape for the two tables that record them.
//
//   - MicrosoftGraphActivityLogs — the Log Analytics / Sentinel table (diagnostic settings export).
//   - GraphAPIAuditEvents       — the Defender XDR advanced-hunting table.
//
// Both record ONE HTTP request to Microsoft Graph: method, URI, status, caller IP, the app and the
// user or service principal, the token. They name the same things differently (AppId vs
// ApplicationId, UserId vs AccountObjectId, UniqueTokenId vs UniqueTokenIdentifier, IPAddress vs
// IpAddress, a numeric status vs a string one), and a request exported from both tables carries the
// same RequestId — so identity and grading read the normalised request below, never a table's own
// spelling. Pure.

import { getCI, isObject, str } from "./siemFieldPick.js";

type Row = Record<string, unknown>;

/** The source name on every row this importer writes. */
export const GRAPH_ACTIVITY_SOURCE = "Microsoft Graph activity";

/** The two table names a row may carry in its `Type` column. */
const TABLE_MARKER = /^(?:MicrosoftGraphActivityLogs|GraphAPIAuditEvents)$/i;

/** One Graph request, whichever table it came from. Empty string = not recorded. */
export interface GraphRequest {
  table: string;
  time: string;
  method: string;
  /** The request path without host and query string, e.g. `/v1.0/users/{guid}/messages`. */
  path: string;
  /** The query parameter NAMES only ($filter, $select…) — never their values (see graphActivityImport.ts). */
  queryParams: string[];
  apiVersion: string;
  /** HTTP status, or null when the row has none or it is not a number. */
  status: number | null;
  ip: string;
  userAgent: string;
  appId: string;
  userId: string;
  servicePrincipalId: string;
  scopes: string;
  roles: string;
  tenantId: string;
  tokenId: string;
  signInId: string;
  sessionId: string;
  requestId: string;
  operationId: string;
  responseSize: string;
  location: string;
}

/** Whether `key` is a column of the row, whatever its value (an empty AppId is still a Graph column). */
function hasKey(row: Row, key: string): boolean {
  const k = key.toLowerCase();
  return Object.keys(row).some((x) => x.toLowerCase() === k);
}

const text = (row: Row, ...keys: string[]): string => {
  for (const k of keys) {
    const v = str(getCI(row, k)).trim();
    if (v) return v;
  }
  return "";
};

/**
 * A Graph request row: method + URI + status, and either the table marker or the pair of Graph-only
 * columns (an app id column AND ServicePrincipalId). Column PRESENCE, not value, so a row whose app
 * or principal is empty — common for user-delegated requests — still qualifies; a generic web or
 * proxy log has the HTTP columns but never ServicePrincipalId.
 */
export function isGraphActivityRecord(row: unknown): boolean {
  if (!isObject(row)) return false;
  if (!hasKey(row, "RequestMethod") || !hasKey(row, "RequestUri") || !hasKey(row, "ResponseStatusCode"))
    return false;
  if (TABLE_MARKER.test(text(row, "Type"))) return true;
  return (hasKey(row, "AppId") || hasKey(row, "ApplicationId")) && hasKey(row, "ServicePrincipalId");
}

/** The same check over a CSV header set (lowercased column names). */
export function isGraphActivityCsv(h: Set<string>): boolean {
  return (
    h.has("requestmethod") &&
    h.has("requesturi") &&
    h.has("responsestatuscode") &&
    (h.has("appid") || h.has("applicationid")) &&
    h.has("serviceprincipalid")
  );
}

/** `https://graph.microsoft.com/v1.0/users?$top=5` → path `/v1.0/users` + query `$top=5`. */
export function splitGraphUri(uri: string): { path: string; query: string } {
  const raw = (uri ?? "").trim();
  const q = raw.indexOf("?");
  const beforeQuery = q < 0 ? raw : raw.slice(0, q);
  const query = q < 0 ? "" : raw.slice(q + 1);
  const host = /^[a-z][a-z0-9+.-]*:\/\/[^/]*/i.exec(beforeQuery);
  const path = host ? beforeQuery.slice(host[0].length) : beforeQuery;
  return { path: path.startsWith("/") ? path : `/${path}`, query };
}

/** The distinct query parameter names, in order, bounded. Values are never kept. */
export function queryParamNames(query: string): string[] {
  const names: string[] = [];
  for (const part of query.split("&")) {
    let name = part.split("=")[0] ?? "";
    try {
      name = decodeURIComponent(name);
    } catch {
      /* keep the raw name */
    }
    name = name.replace(/[^\w$.-]/g, "").slice(0, 40);
    if (name && !names.includes(name)) names.push(name);
    if (names.length >= 12) break;
  }
  return names;
}

function statusOf(v: unknown): number | null {
  const s = str(v).trim();
  if (!/^\d{3}$/.test(s)) return null;
  return Number(s);
}

/** Read one row of either table as a GraphRequest. */
export function readGraphRequest(row: Row): GraphRequest {
  const { path, query } = splitGraphUri(text(row, "RequestUri"));
  const tableRaw = text(row, "Type");
  const table = TABLE_MARKER.test(tableRaw)
    ? tableRaw
    : hasKey(row, "ApplicationId")
      ? "GraphAPIAuditEvents"
      : "MicrosoftGraphActivityLogs";
  return {
    table,
    time: text(row, "TimeGenerated", "Timestamp"),
    method: text(row, "RequestMethod").toUpperCase(),
    path,
    queryParams: queryParamNames(query),
    apiVersion: text(row, "ApiVersion"),
    status: statusOf(getCI(row, "ResponseStatusCode")),
    ip: text(row, "IPAddress", "IpAddress"),
    userAgent: text(row, "UserAgent"),
    appId: text(row, "AppId", "ApplicationId"),
    userId: text(row, "UserId", "AccountObjectId"),
    servicePrincipalId: text(row, "ServicePrincipalId"),
    scopes: text(row, "Scopes"),
    roles: text(row, "Roles"),
    // Log Analytics' TenantId is the WORKSPACE; the Entra tenant is AadTenantId there.
    tenantId: text(row, "AadTenantId") || (hasKey(row, "ApplicationId") ? text(row, "TenantId") : ""),
    tokenId: text(row, "UniqueTokenId", "UniqueTokenIdentifier"),
    signInId: text(row, "SignInActivityId"),
    sessionId: text(row, "SessionId"),
    requestId: text(row, "RequestId", "ClientRequestId"),
    operationId: text(row, "OperationId"),
    responseSize: text(row, "ResponseSizeBytes", "ResponseSize"),
    location: text(row, "Location"),
  };
}

// ───────────────────────────── path templates ─────────────────────────────

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX32 = /^[0-9a-f]{32}$/i;
const NUMERIC = /^\d+$/;
const EMAIL = /^[^@/\s]+@[^@/\s]+$/;
// Mail message, attachment and drive item ids: long opaque base64url/base64 strings ("AAMkAD…",
// "01ABCDEF…") — any segment of 20+ such characters with a digit or an uppercase+lowercase mix.
const OPAQUE = /^[A-Za-z0-9_=+!-]{20,}$/;
/** A key in parentheses: `users('…')`, `drives(…)`, `items(id='…')`. */
const PAREN_KEY = /\(([^()]*)\)$/;

function isIdSegment(seg: string): boolean {
  if (GUID.test(seg) || HEX32.test(seg) || NUMERIC.test(seg) || EMAIL.test(seg)) return true;
  return OPAQUE.test(seg) && /\d/.test(seg) && !/^[a-z]+$/i.test(seg);
}

function decodeSegment(seg: string): string {
  try {
    return decodeURIComponent(seg);
  } catch {
    return seg;
  }
}

/**
 * The request path as a template: every id segment becomes `{id}`, a `root:/folder/file:` drive path
 * becomes `root:{path}:`, a parenthesised key `users('x')` becomes `users({id})`. Lowercased; the API
 * version prefix (`/v1.0`, `/beta`) is dropped. Two reads of different messages share one template.
 */
export function graphPathTemplate(path: string): string {
  const noVersion = path.replace(/^\/+(?:v1\.0|beta)(?=\/|$)/i, "");
  // A drive path `root:/a/b.docx:` (or ending the path, `root:/a/b.docx`) is one item reference.
  const collapsed = noVersion.replace(
    /(root|items\/[^/:]+):\/[^:]*(:|$)/gi,
    (_m, head: string, end: string) => {
      const h = /^items\//i.test(head) ? "items/{id}" : head;
      return `${h}:{path}${end}`;
    },
  );
  const parts = collapsed
    .split("/")
    .filter(Boolean)
    .map((raw) => {
      const seg = decodeSegment(raw);
      if (seg.includes("{path}")) return seg.toLowerCase();
      const paren = PAREN_KEY.exec(seg);
      if (paren) return `${seg.slice(0, paren.index).toLowerCase()}({id})`;
      return isIdSegment(seg) ? "{id}" : seg.toLowerCase();
    });
  return `/${parts.join("/")}`;
}

/** The success family a status belongs to, for keys and wording. */
export function statusClass(status: number | null): "ok" | "redirect" | "fail" | "unknown" {
  if (status === null) return "unknown";
  if (status >= 200 && status < 300) return "ok";
  if (status >= 300 && status < 400) return "redirect";
  return "fail";
}

/** Who made the request: the signed-in user, else the service principal (app-only). */
export function graphActor(r: GraphRequest): { id: string; kind: "user" | "servicePrincipal" | "" } {
  if (r.userId) return { id: r.userId, kind: "user" };
  if (r.servicePrincipalId) return { id: r.servicePrincipalId, kind: "servicePrincipal" };
  return { id: "", kind: "" };
}

/** The fields that are the same request in both tables — what a record's payload hash covers. */
export function graphRequestPayload(r: GraphRequest, rawUri: string): Row {
  const actor = graphActor(r);
  return {
    method: r.method,
    uri: splitGraphUri(rawUri).path + (rawUri.includes("?") ? `?${splitGraphUri(rawUri).query}` : ""),
    status: r.status,
    appId: r.appId.toLowerCase(),
    actor: actor.id.toLowerCase(),
    ip: r.ip,
  };
}

/** The request id a record is identified by across both tables; null when the row has none. */
export function graphActivityRecordId(rec: Row): string | null {
  const id = text(rec, "RequestId");
  return id ? id.toLowerCase() : null;
}
