// The App Gateway golden input (#3719 AC 5): the existing App Gateway fixtures plus requests a
// bundled web-server Sigma rule would match. Parsed WITHOUT a Sigma snapshot, its output must stay
// byte-identical to the output recorded at master 47b850562 (appGatewayGolden.json).
// #4159 changed the fixture by hand: the `aggKey` of an attack row also holds the payload's digest.
// Nothing else in the recorded output differs.
// Synthetic values only: RFC 5737 addresses, example names.

import { accessRow, blobRecord, diagAccessRow, diagWafRow, jsonl, wafRow } from "./appGatewayFixtures.js";

export function appGatewayGoldenText(): string {
  return jsonl([
    accessRow(1),
    accessRow(2, { HttpStatus: 403 }),
    accessRow(3, { RequestQuery: "id=1' UNION SELECT password FROM users--" }),
    accessRow(4, { HttpMethod: "", RequestUri: "", HttpStatus: 400, ErrorInfo: "ERRORINFO_INVALID_REQUEST" }),
    accessRow(5, { HttpMethod: "POST", RequestUri: "/owa/auth/Current/themes/resources/x.js" }),
    accessRow(6, {
      HttpMethod: "POST",
      RequestUri: "/owa/auth/Current/themes/resources/x.js",
      HttpStatus: 404,
    }),
    accessRow(7, {
      HttpMethod: "POST",
      RequestUri: "/tunnel.jsp",
      RequestQuery: "cmd=connect&target=10.0.0.5&port=445",
      UserAgent: "",
    }),
    accessRow(8, { RequestUri: `/search?q=${"A".repeat(700)}` }),
    accessRow(9, { RequestQuery: "id=1' or '1'='1" }),
    wafRow(9),
    accessRow(10, { RequestQuery: "id=1' or '1'='1", HttpStatus: 403 }),
    wafRow(10, { Action: "Blocked" }),
    diagAccessRow(1),
    diagWafRow(1),
    blobRecord("access", 1),
    blobRecord("waf", 1),
    { Type: "AGWPerformanceLogs", TimeGenerated: "2026-12-01T10:00:00Z" },
  ]);
}
