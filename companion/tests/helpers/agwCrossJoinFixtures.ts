// Synthetic App Gateway records for the join across uploads (#3718): the shared fixtures with the
// gateway ids, clients and hosts this issue's tests use. Documentation addresses (RFC 5737) and
// example.test names only.
import { accessRow, wafRow } from "./appGatewayFixtures.js";

type Row = Record<string, unknown>;

export const GW1 =
  "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-test/providers/Microsoft.Network/applicationGateways/agw-test";
export const GW2 = `${GW1}2`;
export const CLIENT = "203.0.113.50";
export const HOST = "app.example.test";

/** The transaction id of request `n` (as the shared fixtures write it). */
export const txnOf = (n: number): string => n.toString(16).padStart(32, "0");
/** The join key of request `n` on `gw`. */
export const keyOf = (n: number, gw = GW1): string => `${gw.toLowerCase()}|${txnOf(n)}`;

/**
 * A request; by default a SQLi request answered 200 that the request inspector flags on its own
 * (Medium), so it stays in the forensic timeline. The issue's `id=1'--` is not flagged: that request
 * is Info, lives in the super-timeline, and a WAF file imported after it only counts it (AC 9).
 */
export function req(n: number, over: Row = {}): Row {
  return accessRow(n, {
    _ResourceId: GW1,
    ClientIp: CLIENT,
    Host: HOST,
    OriginalHost: HOST,
    RequestUri: "/item.aspx",
    RequestQuery: "id=1' or '1'='1",
    ...over,
  });
}

/** A WAF record on request `n`; by default rule 942100 (SQLi), Matched. */
export function waf(n: number, over: Row = {}): Row {
  return wafRow(n, { _ResourceId: GW1, ClientIp: CLIENT, Hostname: HOST, RequestUri: "/item.aspx", ...over });
}
