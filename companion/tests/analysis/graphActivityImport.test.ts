import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { detectImportKind } from "../../src/analysis/importDetect.js";
import {
  graphPathTemplate,
  isGraphActivityRecord,
  queryParamNames,
  readGraphRequest,
} from "../../src/analysis/graphActivityRecord.js";
import { gradeGraphRequest } from "../../src/analysis/graphActivityGrade.js";
import {
  graphActivityNoteDetail,
  mapGraphRequest,
  parseGraphActivity,
} from "../../src/analysis/graphActivityImport.js";
import { GRAPH_BULK_MIN, graphBulkReadSummaries } from "../../src/analysis/graphBulkRead.js";
import { cloudRecordIdentity } from "../../src/analysis/cloudRecordIdentity.js";
import { compileText } from "../../src/analysis/taggerStore.js";
import { runTagger } from "../../src/analysis/tagger.js";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import type { SiemIoc } from "../../src/analysis/siemImport.js";
import { APP, G, IP, SP, USER, jsonl, mgal, xdr } from "../helpers/graphActivityFixtures.js";

// #3689 — Microsoft Graph request logs: MicrosoftGraphActivityLogs and GraphAPIAuditEvents.

const map = (row: Record<string, unknown>, i = 0) => mapGraphRequest(row, new Map<string, SiemIoc>(), i)!;

describe("detection (#3689)", () => {
  it("routes both tables to the graph importer, as JSON Lines and as a JSON array", () => {
    expect(detectImportKind("a.jsonl", jsonl([mgal({ n: 1 })]))).toBe("graph");
    expect(detectImportKind("b.jsonl", jsonl([xdr({ n: 1 })]))).toBe("graph");
    expect(detectImportKind("c.json", JSON.stringify([xdr({ n: 1 })]))).toBe("graph");
  });

  it("claims a sparse row (no Type column, empty app and principal) by its Graph-only columns", () => {
    const row = { ...mgal({ n: 1 }), AppId: "", ServicePrincipalId: "", Type: undefined };
    expect(isGraphActivityRecord(JSON.parse(JSON.stringify(row)))).toBe(true);
  });

  it("does not claim a generic HTTP log that has method, URI and status but no Graph columns", () => {
    const web = { RequestMethod: "GET", RequestUri: "/index.html", ResponseStatusCode: 200, ClientIp: IP };
    expect(isGraphActivityRecord(web)).toBe(false);
    expect(detectImportKind("w.jsonl", jsonl([web]))).not.toBe("graph");
  });

  it("leaves a Defender advanced-hunting row (ActionType) to the mdehunting importer", () => {
    const ah = {
      Timestamp: "2026-11-01T10:00:00Z",
      DeviceName: "ws01",
      ActionType: "ProcessCreated",
      FileName: "cmd.exe",
      InitiatingProcessFileName: "explorer.exe",
    };
    expect(detectImportKind("ah.jsonl", jsonl([ah]))).toBe("mdehunting");
  });

  it("routes a CSV export of the table by its header", () => {
    const csv =
      "TimeGenerated,RequestMethod,RequestUri,ResponseStatusCode,AppId,ServicePrincipalId,UserId\n" +
      `2026-11-01T10:00:00Z,GET,${G}/me,200,${APP},,${USER}\n`;
    expect(detectImportKind("g.csv", csv)).toBe("graph");
  });
});

describe("reading both shapes (#3689)", () => {
  it("normalises names, string status and the URI", () => {
    const r = readGraphRequest(
      xdr({ n: 1, uri: `${G}/users?$filter=startswith(displayName,'adm')&$top=5`, status: 403 }),
    );
    expect(r).toMatchObject({
      method: "GET",
      path: "/v1.0/users",
      status: 403,
      ip: IP,
      appId: APP,
      userId: USER,
    });
    expect(r.queryParams).toEqual(["$filter", "$top"]);
    expect(r.tokenId).toBe("SyntheticToken0001");
  });

  it("uses the Entra tenant (AadTenantId), never the Log Analytics workspace TenantId", () => {
    expect(readGraphRequest(mgal({ n: 1 })).tenantId).toBe("00000000-0000-4000-8000-0000000000aa");
  });

  it("templates ids: GUIDs, 32-hex, numbers, UPNs, users('…'), opaque message ids, drive paths", () => {
    expect(
      graphPathTemplate(`/v1.0/users/${USER}/messages/AAMkADAwATM3ZmYAZS0xMjM0NTY3ODkwAEYAAAAAAA==`),
    ).toBe("/users/{id}/messages/{id}");
    expect(graphPathTemplate("/beta/users/someone@example.test/getMemberGroups")).toBe(
      "/users/{id}/getmembergroups",
    );
    expect(graphPathTemplate("/v1.0/users/0123456789abcdef0123456789abcdef/manager")).toBe(
      "/users/{id}/manager",
    );
    expect(graphPathTemplate("/v1.0/security/incidents/12")).toBe("/security/incidents/{id}");
    expect(graphPathTemplate("/v1.0/users('someone@example.test')/strongAuthenticationDetail")).toBe(
      "/users({id})/strongauthenticationdetail",
    );
    expect(graphPathTemplate("/v1.0/me/drive/root:/Finance/payroll 2026.xlsx:/content")).toBe(
      "/me/drive/root:{path}:/content",
    );
    expect(graphPathTemplate("/beta/me/settings/regionalAndLanguageSettings")).toBe(
      "/me/settings/regionalandlanguagesettings",
    );
  });

  it("keeps only query parameter names, never values", () => {
    expect(queryParamNames("$search=%22password%22&$select=id,subject")).toEqual(["$search", "$select"]);
  });
});

describe("grading (#3689)", () => {
  const g = (m: string, p: string, s: number | null = 200) => gradeGraphRequest(m, graphPathTemplate(p), s);

  it("every read, and every read-like POST function, is Info", () => {
    expect(g("GET", "/v1.0/users").severity).toBe("Info");
    for (const p of [
      "/beta/$batch",
      "/beta/roleManagement/directory/estimateAccess",
      `/v1.0/directoryObjects/${USER}/getMemberGroups`,
      "/v1.0/directoryObjects/getByIds",
      "/v1.0/security/runHuntingQuery",
    ])
      expect(g("POST", p).severity, p).toBe("Info");
  });

  it("grades the changes an attacker makes through Graph, with Entra-audit MITRE", () => {
    expect(g("POST", `/v1.0/applications/${USER}/addPassword`)).toMatchObject({
      severity: "High",
      mitre: ["T1098.001"],
    });
    expect(g("POST", "/beta/roleManagement/directory/roleAssignments")).toMatchObject({
      severity: "High",
      mitre: ["T1098.003"],
    });
    expect(g("POST", `/v1.0/directoryRoles/${USER}/members/$ref`).severity).toBe("High");
    expect(g("POST", "/beta/directory/consentToApp")).toMatchObject({ severity: "High", mitre: ["T1528"] });
    expect(g("POST", `/v1.0/servicePrincipals/${SP}/appRoleAssignedTo`)).toMatchObject({
      mitre: ["T1098.003"],
    });
    expect(g("PATCH", `/beta/identity/conditionalAccess/policies/${USER}`).mitre).toEqual(["T1556.009"]);
    expect(g("PATCH", `/v1.0/internal/policies/multiConditionalAccessPolicies/${USER}`).severity).toBe(
      "High",
    );
    expect(g("POST", "/v1.0/me/mailFolders/inbox/messageRules").mitre).toEqual(["T1564.008"]);
    expect(g("POST", `/v1.0/users/${USER}/authentication/temporaryAccessPassMethods`).severity).toBe("High");
    expect(g("POST", `/v1.0/users/${USER}/authentication/phoneMethods`)).toMatchObject({
      severity: "Medium",
    });
    expect(g("POST", "/v1.0/identityProtection/riskyUsers/dismiss").severity).toBe("Medium");
    expect(g("PATCH", "/v1.0/me/mailboxSettings").op).toBe("mailbox settings updated");
  });

  it("an unlisted change is Low; a refused change is one step lower", () => {
    expect(g("PATCH", "/v1.0/security/incidents/12").severity).toBe("Low");
    expect(g("POST", `/v1.0/applications/${USER}/addPassword`, 403).severity).toBe("Medium");
    expect(g("PATCH", "/v1.0/security/incidents/12", 400).severity).toBe("Info");
    expect(g("POST", `/v1.0/applications/${USER}/addPassword`, null).severity).toBe("High");
  });
});

describe("mapping (#3689)", () => {
  it("a graded change is its own row with token, sign-in and request ids", () => {
    const row = map(
      mgal({ n: 7, method: "POST", uri: `${G}/applications/${USER}/addPassword`, session: "sess-1" }),
    );
    expect(row.severity).toBe("High");
    expect(row.description).toBe(
      `Graph API POST /applications/{id}/addpassword — credential added to application or service principal by ${USER} via app ${APP} from ${IP}`,
    );
    expect(row.message).toMatch(
      /token SyntheticToken0001; sign-in SyntheticSignIn0001; session sess-1; request /,
    );
    expect(row.message).not.toMatch(/first request of the group/);
    expect(row.canonical?.authentication?.credentialId).toBe("SyntheticToken0001");
    expect(row.canonical?.network?.source).toEqual({ address: IP, provenance: "edge-observed" });
    expect(row.aggKey).toContain("00000000-0000-4000-9000-000000000007");
  });

  it("names a service principal as the caller of an app-only request", () => {
    const row = map(mgal({ n: 1, sp: SP, uri: `${G}/users` }));
    expect(row.description).toContain(`by ${SP}`);
    expect(row.canonical?.cloud?.principalType).toBe("servicePrincipal");
  });

  it("says a failed request failed, with its status", () => {
    const row = map(xdr({ n: 1, method: "POST", uri: `${G}/applications/${USER}/addPassword`, status: 403 }));
    expect(row.description).toMatch(/ failed \(403\)$/);
    expect(row.severity).toBe("Medium");
  });

  it("keeps the query string out of the description, the aggregation key and the message", () => {
    const row = map(mgal({ n: 1, uri: `${G}/users?$filter=displayName eq 'mimikatz-secret'` }));
    for (const v of [row.description, row.aggKey, row.message ?? ""]) expect(v).not.toMatch(/mimikatz/);
    expect(row.message).toMatch(/query parameters \$filter \(values not kept\)/);
  });
});

describe("aggregation and dedup (#3689)", () => {
  it("repeated identical reads collapse into one counted Info row; changes stay one per request", () => {
    const reads = Array.from({ length: 30 }, (_, i) =>
      mgal({ n: i + 1, uri: `${G}/users/${USER}`, token: `tok${i}` }),
    );
    const writes = [1, 2].map((i) =>
      mgal({
        n: 100 + i,
        method: "POST",
        uri: "https://graph.microsoft.com/beta/roleManagement/directory/roleAssignments",
      }),
    );
    const r = parseGraphActivity(jsonl([...reads, ...writes]));
    const info = r.events.filter((e) => e.severity === "Info");
    expect(info).toHaveLength(1);
    expect(info[0].count).toBe(30);
    expect(r.events.filter((e) => e.severity === "High")).toHaveLength(2);
  });

  it("one request is one identity in both tables, and a duplicate there, not a conflict", () => {
    const a = cloudRecordIdentity("graph-activity", mgal({ n: 5, uri: `${G}/users?$top=5` }));
    const b = cloudRecordIdentity("graph-activity", xdr({ n: 5, uri: `${G}/users?$top=5` }, 1));
    const c = cloudRecordIdentity("graph-activity", xdr({ n: 5, uri: `${G}/users?$top=5` }, 2));
    expect(a.key).toBe(b.key);
    expect(a.payloadHash).toBe(b.payloadHash);
    expect(b.payloadHash).toBe(c.payloadHash);
    expect(a.hashIdentified).toBe(false);
  });

  it("without a RequestId, two alike requests at different times stay two records (review)", () => {
    const strip = (r: Record<string, unknown>) => ({ ...r, RequestId: "" });
    const a = cloudRecordIdentity(
      "graph-activity",
      strip(mgal({ n: 1, method: "POST", uri: `${G}/applications` })),
    );
    const b = cloudRecordIdentity(
      "graph-activity",
      strip(mgal({ n: 1, method: "POST", uri: `${G}/applications`, time: "2026-11-01T15:00:00Z" })),
    );
    expect(a.hashIdentified).toBe(true);
    expect(a.key).not.toBe(b.key);
  });

  it("a different request under the same id is a conflict", () => {
    const a = cloudRecordIdentity("graph-activity", mgal({ n: 5, uri: `${G}/users` }));
    const b = cloudRecordIdentity("graph-activity", mgal({ n: 5, uri: `${G}/groups` }));
    expect(a.key).toBe(b.key);
    expect(a.payloadHash).not.toBe(b.payloadHash);
  });
});

describe("bulk mailbox and drive reads (#3689)", () => {
  const msg = (i: number) => `${G}/users/${USER}/messages/AAMkADsynthetic${String(i).padStart(8, "0")}x1`;

  it("one Medium row per token that read many distinct messages; retries do not count", () => {
    const rows = Array.from({ length: GRAPH_BULK_MIN }, (_, i) => mgal({ n: i + 1, uri: msg(i) }));
    const retries = rows.slice(0, 10).map((r, i) => ({ ...r, RequestId: `retry-${i}` }));
    const [s, ...rest] = graphBulkReadSummaries([...rows, ...retries]);
    expect(rest).toHaveLength(0);
    expect(s.severity).toBe("Medium");
    expect(s.mitreTechniques).toEqual(["T1114.002"]);
    expect(s.description).toContain(`read ${GRAPH_BULK_MIN} distinct mail message(s)`);
    expect(s.message).toContain("token SyntheticToken0001");
  });

  it("stays silent below the bar, and on list calls and failed reads", () => {
    const few = Array.from({ length: GRAPH_BULK_MIN - 1 }, (_, i) => mgal({ n: i + 1, uri: msg(i) }));
    const lists = Array.from({ length: 80 }, (_, i) =>
      mgal({ n: 500 + i, uri: `${G}/me/messages?$skip=${i}` }),
    );
    const failed = Array.from({ length: 80 }, (_, i) =>
      mgal({ n: 900 + i, uri: msg(1000 + i), status: 404 }),
    );
    expect(graphBulkReadSummaries([...few, ...lists, ...failed])).toHaveLength(0);
  });

  it("counts drive downloads answered 302 as download URLs issued", () => {
    const rows = Array.from({ length: GRAPH_BULK_MIN }, (_, i) =>
      mgal({
        n: i + 1,
        uri: `${G}/drives/b!synthetic00drive01/items/01SYNTHETIC${String(i).padStart(10, "0")}/content`,
        status: 302,
      }),
    );
    const [s] = graphBulkReadSummaries(rows);
    expect(s.mitreTechniques).toEqual(["T1530"]);
    expect(s.message).toMatch(/answered 302 \(a download URL was issued/);
  });

  it("groups token-less requests by caller, app and hour, and says so", () => {
    const rows = Array.from({ length: GRAPH_BULK_MIN }, (_, i) => ({
      ...mgal({ n: i + 1, uri: msg(i) }),
      UniqueTokenId: "",
    }));
    const [s] = graphBulkReadSummaries(rows);
    expect(s.message).toMatch(
      /no token id recorded — grouped by caller and app within the hour 2026-11-01T10:00Z/,
    );
  });
});

describe("the content tagger and caller-chosen URI text (#3689)", () => {
  const rules = compileText(
    readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
  );

  it("a custom message rule on a query VALUE cannot raise a routine read", () => {
    const custom = compileText(
      "t_query:\n  description: query bait\n  severity: High\n  any:\n    - { field: message, contains: ['mimikatz'] }\n    - { field: description, contains: ['mimikatz'] }\n",
    );
    const row = map(mgal({ n: 1, uri: `${G}/users?$search="mimikatz"` }));
    expect(createPreGrader(custom).grade([row]).raised).toBe(0);
    // …and the same rule does raise a row whose text carries the word, so it is the importer that holds.
    expect(createPreGrader(custom).grade([{ ...row, message: "mimikatz" }]).raised).toBe(1);
  });

  it("the shipped rules leave routine reads of both tables Info", () => {
    const rows = [
      mgal({ n: 1, uri: `${G}/me` }),
      xdr({ n: 2, uri: "https://graph.microsoft.com/beta/servicePrincipals?$top=999" }),
      mgal({ n: 3, uri: `${G}/subscribedSkus` }),
    ].map((r, i) => map(r, i));
    const events = rows.map((m, i) => ({
      id: `e${i}`,
      timestamp: m.timestamp,
      description: m.description,
      message: m.message,
      severity: m.severity,
      mitreTechniques: m.mitre,
      relatedFindingIds: [],
      sourceScreenshots: [],
      sources: m.sources,
    }));
    const perEvent = runTagger(events, rules).perEvent;
    for (const hit of perEvent) expect(hit?.severity ?? "Info").toBe("Info");
  });
});

describe("a record time that is not a time (#3783)", () => {
  it("keeps the request undated, counts it and names it in the note", () => {
    const bad = mgal({
      n: 1,
      method: "POST",
      uri: `${G}/applications/${USER}/addPassword`,
      time: "yesterday-ish",
    });
    const out = parseGraphActivity(jsonl([bad, mgal({ n: 2 })]));
    const add = out.events.find((e) => /addpassword/i.test(e.description));
    const me = out.events.find((e) => /GET \/me /.test(e.description));
    expect(add?.timestamp).toBe("");
    expect(me?.timestamp).toBe("2026-11-01T10:00:00.0000000Z");
    expect(out.undatedTimes).toBe(1);
    expect(graphActivityNoteDetail(out)).toBe("1 record(s) with an unreadable time, kept undated");
  });
});
