// Fixtures for the gateway log ↔ IIS log join of file-transfer rows (#4172). Synthetic values only:
// RFC 5737 and RFC 1918 addresses, `.test` names, invented request IDs.
import { accessRow } from "./appGatewayFixtures.js";

export const CLIENT = "203.0.113.50";
export const GATEWAY_A = "10.0.2.4";
export const GATEWAY_B = "10.0.2.5";
export const BACKEND = "10.0.1.4";
export const PORT = "80";
export const COMPUTER = "WEB01";
export const PAGE = "/up/get.aspx";
export const T0 = Date.parse("2026-12-01T10:00:00Z");

/** Request ID `n`, as the gateway sends it: 32 hex characters. */
export const idOf = (n: number): string => `${n.toString(16).padStart(8, "0")}a1b2c3d4e5f60718293a4b5c`;
/** The same ID with the dashes a log export can add. */
export const dashed = (id: string): string =>
  `${id.slice(0, 8)}-${id.slice(8, 12)}-${id.slice(12, 16)}-${id.slice(16, 20)}-${id.slice(20)}`;
export const fileOf = (n: number | string): string => `C:\\Data\\report-${n}.xlsx`;

/** One request as both logs can see it. */
export interface Req {
  /** The request's ID; null: the log has none for it. */
  n: number | null;
  /** Seconds after T0. */
  at: number;
  file?: string | string[];
  method?: string;
  /** The client address in the IIS log (a gateway address, or a direct client). */
  via?: string;
  server?: string;
  port?: string;
  status?: number;
  page?: string;
  /** Replaces the ID text in the IIS log. */
  idText?: string;
}

const queryOf = (r: Req): string =>
  [r.file ?? fileOf(r.n ?? "x")]
    .flat()
    .map((f, i) => `p${i || ""}=${encodeURIComponent(f)}`)
    .join("&");

/** The gateway's access records. */
export const gatewayRecords = (reqs: readonly Req[]): Record<string, unknown>[] =>
  reqs.map((r) =>
    accessRow(1, {
      TimeGenerated: new Date(T0 + r.at * 1000).toISOString(),
      ClientIp: CLIENT,
      HttpMethod: r.method ?? "GET",
      RequestUri: r.page ?? PAGE,
      RequestQuery: queryOf(r),
      HttpStatus: r.status ?? 200,
      TransactionId: r.n === null ? "" : idOf(r.n),
      ServerRouted: `${r.server ?? BACKEND}:${r.port ?? PORT}`,
    }),
  );

export interface IisOptions {
  /** The ID column's name; null: the log has no such column. */
  column?: string | null;
  /** More columns: name -> value for a request. */
  extra?: Record<string, (r: Req) => string>;
  computer?: string;
}

/** The IIS log of the same requests, `skew` seconds later by the server's clock. */
export function iisLog(reqs: readonly Req[], opts: IisOptions = {}, skew = 1): string {
  const column = opts.column === undefined ? "x-appgw-trace-id" : opts.column;
  const extra = Object.entries(opts.extra ?? {});
  const fields = [
    "date time s-computername s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip",
    "cs(User-Agent) sc-status sc-substatus sc-win32-status sc-bytes",
    ...(column ? [column] : []),
    ...extra.map(([name]) => name),
  ].join(" ");
  const lines = reqs.map((r) => {
    const [date, time] = new Date(T0 + (r.at + skew) * 1000).toISOString().slice(0, 19).split("T");
    return [
      date,
      time,
      opts.computer ?? COMPUTER,
      r.server ?? BACKEND,
      r.method ?? "GET",
      r.page ?? PAGE,
      queryOf(r),
      r.port ?? PORT,
      "-",
      r.via ?? GATEWAY_A,
      "curl/8.0.1",
      r.status ?? 200,
      0,
      0,
      1700,
      ...(column ? [r.idText ?? (r.n === null ? "-" : idOf(r.n))] : []),
      ...extra.map(([, value]) => value(r)),
    ].join(" ");
  });
  return [
    "#Software: Microsoft Internet Information Services 10.0",
    "#Version: 1.0",
    `#Fields: ${fields}`,
    ...lines,
  ].join("\r\n");
}

/** `count` requests for different files, one a second, IDs from `from`. */
export const burst = (count: number, from = 1, over: Partial<Req> = {}): Req[] =>
  Array.from({ length: count }, (_, i) => ({ n: from + i, at: i, ...over }));
