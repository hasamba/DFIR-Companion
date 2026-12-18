// Synthetic App Gateway records for the web-server Sigma tests (#3719): the #3692 builders with a
// documentation gateway, an example.test host and an RFC 5737 client. No real names or addresses.

import { accessRow, wafRow } from "./appGatewayFixtures.js";

type Row = Record<string, unknown>;

export const AGW_TEST =
  "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/agw-test";
export const CLIENT = "203.0.113.10";
export const HOST = "www.example.test";

/** Bundled SigmaHQ rule ids the tests name. */
export const HAFNIUM = "67bce556-312f-4c81-9162-c3c9ff2599b2"; // web_exchange_exploitation_hafnium.yml
export const REGEORG = "2ea44a60-cfda-11ea-87d0-0242ac130003"; // web_webshell_regeorg.yml
export const WEBSHELL = "7ff9db12-1b94-4a79-ba68-a2402c5d6729"; // web_win_webshells_in_access_logs.yml (T1505.003)

/** A POST target the HAFNIUM rule's selection_1 matches. */
export const HAFNIUM_PATH = "/owa/auth/Current/themes/resources/x.js";

const site = { ClientIp: CLIENT, Host: HOST, OriginalHost: HOST, _ResourceId: AGW_TEST };

/** An AGWAccessLogs request on the test gateway. */
export const agwRequest = (n: number, over: Row = {}): Row => accessRow(n, { ...site, ...over });

/** An AGWFirewallLogs record of the same transaction number on the test gateway. */
export const agwWaf = (n: number, over: Row = {}): Row =>
  wafRow(n, { ClientIp: CLIENT, Hostname: HOST, _ResourceId: AGW_TEST, ...over });
