// What names one web request in two logs (#4172): the ID a gateway gave it, and the server that answered.
//
// Azure Application Gateway sends its ID to the server in the header `x-appgw-trace-id` and logs the same
// ID as `transactionId`. The access log can write it with dashes, the header has none, so both are read as
// 32 hex digits. IIS logs a header only in a custom column, and an administrator chooses its name: the
// header's own name is used when the log has it, else the VALUE decides, and only when one column fits.

import { isIP } from "node:net";
import { field, type AgwFields } from "./appGatewayRecord.js";
import type { IisRequest } from "./iisLogRead.js";

export interface WebRequestRef {
  /** 32 lower-case hex digits. */
  id: string;
  /** "<address>:<port>" of the server that answered; absent when the log does not say. */
  server?: string;
}

const ID_RE = /^[0-9a-f]{32}$/;
const HEADER_COLUMNS = ["x-appgw-trace-id", "cs(x-appgw-trace-id)"] as const;
// Everything IIS itself can log. A value here is the client's or the server's own fact, never the ID.
const STANDARD_COLUMNS: ReadonlySet<string> = new Set(
  (
    "date time s-sitename s-computername s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip " +
    "cs-version cs(user-agent) cs(cookie) cs(referer) cs(referrer) cs-host sc-status sc-substatus " +
    "sc-win32-status sc-bytes cs-bytes time-taken streamid crypt-protocol crypt-cipher crypt-hash " +
    "crypt-keyexchange"
  ).split(" "),
);

export function normalizeRequestId(value: string | undefined): string | undefined {
  const id = (value ?? "").trim().replace(/-/g, "").toLowerCase();
  return ID_RE.test(id) ? id : undefined;
}

/** IPv4 as it is; IPv6 in lower case, compressed, without brackets. */
function addressOf(value: string): string | undefined {
  const bare = value.replace(/^\[|\]$/g, "");
  const kind = isIP(bare);
  if (kind === 4) return bare;
  if (kind !== 6 || bare.includes("%")) return undefined;
  return new URL(`http://[${bare}]/`).hostname.slice(1, -1);
}

export function serverKey(address: string, port: string): string | undefined {
  const at = addressOf(address);
  return at && /^[1-9]\d{0,4}$/.test(port) && Number(port) <= 65535 ? `${at}:${port}` : undefined;
}

const refOf = (id: string | undefined, server: string | undefined): WebRequestRef | undefined =>
  id ? { id, ...(server ? { server } : {}) } : undefined;

/** A gateway access record's request. After a retry `serverRouted` lists every try: the last one answered. */
export function agwRequestRef(f: AgwFields): WebRequestRef | undefined {
  const last =
    field(f, "serverrouted")
      .split(/[,\s]+/)
      .filter(Boolean)
      .pop() ?? "";
  const at = last.lastIndexOf(":");
  return refOf(
    normalizeRequestId(field(f, "transactionid")),
    at > 0 ? serverKey(last.slice(0, at), last.slice(at + 1)) : undefined,
  );
}

const isCustom = (column: string): boolean => !STANDARD_COLUMNS.has(column) && !column.includes("cookie");

/** An IIS record's request; undefined when no column, or more than one, can be the ID. */
export function iisRequestRef(r: IisRequest): WebRequestRef | undefined {
  const named = HEADER_COLUMNS.filter((c) => r.get(c) !== undefined);
  const columns = named.length ? named : r.columns.filter(isCustom);
  const found = columns.map((c) => normalizeRequestId(r.get(c))).filter((id) => id !== undefined);
  const id = named.length ? found[0] : found.length === 1 ? found[0] : undefined;
  return refOf(id, serverKey(r.get("s-ip") ?? "", r.get("s-port") ?? ""));
}
