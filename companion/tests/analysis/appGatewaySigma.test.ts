import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { learnAgwJoin, parseAppGateway } from "../../src/analysis/appGatewayImport.js";
import { readCloudRecords } from "../../src/analysis/cloudRecords.js";
import { parseCombinedLog } from "../../src/analysis/combinedLogImport.js";
import { loadBundledSigmaRuleSet } from "../../src/analysis/sigmaBundledRules.js";
import { createSigmaImportGrader } from "../../src/analysis/sigmaImportGrade.js";
import { matchSigmaRecord } from "../../src/analysis/sigmaRuleSet.js";
import { buildWebSigmaRecord, WEB_VETO_NOTE } from "../../src/analysis/sigmaWebRecord.js";
import { sigmaMatchRecordOf } from "../../src/analysis/sigmaMatchRecord.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { appGatewayGoldenText } from "../helpers/appGatewayGolden.js";
import {
  CLIENT,
  HAFNIUM,
  HAFNIUM_PATH,
  REGEORG,
  WEBSHELL,
  agwRequest,
  agwWaf,
} from "../helpers/appGatewaySigmaFixtures.js";
import { jsonl } from "../helpers/appGatewayFixtures.js";

// #3719 — App Gateway access rows graded by the bundled web-server Sigma pack. Synthetic values only.

const golden = JSON.parse(
  readFileSync(fileURLToPath(new URL("../fixtures/appGatewayGolden.json", import.meta.url)), "utf8"),
) as Record<string, unknown>;

/**
 * The output without the #3718 join blocks: `agwAccess` on access rows, and the WAF rows' envelope
 * (new in #3718, it carries only `agwWaf`), and without the source file's hash (new in #4228).
 * Everything else must stay as recorded at master.
 */
function withoutJoinBlocks(value: unknown): unknown {
  return JSON.parse(JSON.stringify(value), (key, v: unknown) => {
    if (key === "agwAccess" || key === "sourceArtifactHash") return undefined;
    const c = (v as { canonical?: { producer?: { importer?: string } } } | null)?.canonical;
    if (c?.producer?.importer === "azure-app-gateway-waf") {
      const { canonical: _c, ...rest } = v as Record<string, unknown>;
      return rest;
    }
    return v;
  });
}

// protects=the App Gateway import output when Sigma grading is off; fails_when=any byte of a row,
// IOC or streamed row changes without a snapshot; no_claim=anything about graded output.
describe("App Gateway without a Sigma snapshot (#3719 AC 5)", () => {
  const text = appGatewayGoldenText();
  const pick = (r: ReturnType<typeof parseAppGateway>) => ({ events: r.events, iocs: r.iocs });

  it("is byte-identical to the output recorded at master", () => {
    const { records } = readCloudRecords(text);
    const streamed = parseAppGateway("", {
      records,
      rowsOnly: true,
      recordIndexBase: 5000,
      join: learnAgwJoin(records),
    });
    const now = {
      rows: pick(parseAppGateway(text, { aggregate: false })),
      aggregated: pick(parseAppGateway(text)),
      streamed: { mapped: streamed.mapped, rowRecords: streamed.rowRecords, iocs: streamed.iocs },
    };
    // #3718 AC 3, #4228: the in-upload output is unchanged apart from the join blocks and the file hash.
    expect(JSON.stringify(withoutJoinBlocks(now))).toBe(JSON.stringify(golden));
  });
});

// The rule statuses are pinned: HAFNIUM, ReGeorg and the web-shell rule are `test` status.
const { set } = loadBundledSigmaRuleSet({ statuses: ["stable", "test"] });
const snap = createSigmaImportGrader(set).snapshot()!;

const parse = (rows: Record<string, unknown>[]) =>
  parseAppGateway(jsonl(rows), { aggregate: false, sigma: snap });
const only = (rows: Record<string, unknown>[]): SiemEvent => {
  const r = parse(rows).events.filter((e) => e.sources?.includes("Azure Application Gateway"));
  expect(r).toHaveLength(1);
  return r[0];
};
const ids = (e: SiemEvent) => (sigmaMatchRecordOf(e) ?? []).map((m) => m.id);
const entry = (e: SiemEvent, id: string) => (sigmaMatchRecordOf(e) ?? []).find((m) => m.id === id);
const combined = (method: string, target: string, status: number, ref = "-", ua = "curl/8.0.1") =>
  parseCombinedLog(
    `${CLIENT} - - [01/Dec/2026:10:00:00 +0000] "${method} ${target} HTTP/1.1" ${status} 512 "${ref}" "${ua}"`,
    { aggregate: false, sigma: snap },
  ).events[0];

// protects=an answered App Gateway request a bundled web-server rule flags is graded by it, exactly
// as the same request in a combined log; fails_when=the row is not graded, graded by another rule or
// level, or carries no provenance; no_claim=coverage of every web-server rule.
describe("App Gateway access rows graded by the web-server Sigma pack (#3719 AC 1)", () => {
  it("raises an answered HAFNIUM request to the rule's level, with its provenance", () => {
    const e = only([agwRequest(1, { HttpMethod: "POST", RequestUri: HAFNIUM_PATH })]);
    expect(e.severity).toBe("High");
    expect(e.description).toMatch(/^Sigma: Exchange Exploitation Used by HAFNIUM/);
    expect(entry(e, HAFNIUM)).toMatchObject({ graded: true, level: "high" });
    expect(e.canonical?.producer.ruleVersions).toContain(snap.token);
  });

  it("matches the same rule at the same severity as the same request in a combined log", () => {
    const agw = only([agwRequest(1, { HttpMethod: "POST", RequestUri: HAFNIUM_PATH })]);
    const web = combined("POST", HAFNIUM_PATH, 200);
    expect(ids(agw)).toEqual(ids(web));
    expect(ids(agw)).toContain(HAFNIUM);
    expect(agw.severity).toBe(web.severity);
  });

  it("stamps the token on an unmatched row and counts only matched rows", () => {
    const r = parse([agwRequest(1), agwRequest(2, { HttpMethod: "POST", RequestUri: HAFNIUM_PATH })]);
    expect(r.sigmaRowsMatched).toBe(1);
    expect(r.events.every((e) => e.canonical?.producer.ruleVersions?.includes(snap.token))).toBe(true);
    expect(parseAppGateway(jsonl([agwRequest(1)])).sigmaRowsMatched).toBeUndefined();
  });
});

// protects=the web status veto on App Gateway rows; fails_when=a match on an unanswered request
// raises it, or a web-shell rule is vetoed; no_claim=which rules are veto-exempt (sigmaWebRecord).
describe("the status veto (#3719 AC 2, S2)", () => {
  for (const status of [404, 403]) {
    it(`only tags the HAFNIUM request answered ${status}, keeps the importer grade, and says why`, () => {
      const e = only([agwRequest(1, { HttpMethod: "POST", RequestUri: HAFNIUM_PATH, HttpStatus: status })]);
      expect(e.severity).toBe(status === 403 ? "Low" : "Info");
      expect(e.description).not.toMatch(/^Sigma/);
      expect(entry(e, HAFNIUM)).toMatchObject({ graded: false });
      expect(e.message).toContain(WEB_VETO_NOTE);
    });
  }

  it("lets a web-shell rule (T1505.003) raise a request answered 404", () => {
    const e = only([
      agwRequest(1, { RequestUri: "/upload/shell.aspx", RequestQuery: "cmd=whoami", HttpStatus: 404 }),
    ]);
    expect(entry(e, WEBSHELL)).toMatchObject({ graded: true });
    expect(e.severity).toBe("High");
    expect(e.message).not.toContain(WEB_VETO_NOTE);
  });
});

// protects=App Gateway's never-logged referer reads as UNKNOWN, not absent; fails_when=a
// `cs-referer: null` rule (ReGeorg) matches on a field the log never recorded; no_claim=UA semantics
// (a logged empty UA stays "", S1), which App Gateway keeps unchanged.
describe("not recorded is not 'not logged' (#3719 AC 3, S1)", () => {
  const parts = {
    method: "POST",
    target: "/tunnel.jsp?cmd=connect&target=10.0.0.5&port=445",
    referer: "-",
    ua: "-",
    user: "",
    host: "",
    client: CLIENT,
    status: 200,
    clipped: new Set<string>(),
  };
  const regeorg = (rec: Record<string, unknown>) =>
    matchSigmaRecord(set, "web-server", rec).matches.map((m) => m.ref.id);

  it("ReGeorg answers incomplete when the referer is not recorded, and matches when it was not logged", () => {
    const unknown = buildWebSigmaRecord({ ...parts, notRecorded: ["referer", "user"] }, "webserver");
    expect(regeorg(unknown)).not.toContain(REGEORG);
    expect(matchSigmaRecord(set, "web-server", unknown).incomplete).toBeGreaterThan(0);
    expect(regeorg(buildWebSigmaRecord(parts, "webserver"))).toContain(REGEORG);
    expect(ids(combined("POST", parts.target, 200, "-", "-"))).toContain(REGEORG);
  });

  it("never grades a UA-less ReGeorg-shaped App Gateway request with ReGeorg", () => {
    const e = only([
      agwRequest(1, {
        HttpMethod: "POST",
        RequestUri: "/tunnel.jsp",
        RequestQuery: "cmd=connect&target=10.0.0.5&port=445",
        UserAgent: "",
      }),
    ]);
    expect(ids(e)).not.toContain(REGEORG);
  });
});

// protects=the Sigma record is built from the inspector's bounded target, as in the combined log;
// fails_when=a rule matches text past the inspector's bound, or misses text inside it; no_claim=the
// bound itself (webRequestDecode.ts).
describe("a clipped target (#3719 AC 4, R2)", () => {
  const pad = "A".repeat(70_000);

  it("matches a hit inside the retained portion, as the combined log does", () => {
    const target = `${HAFNIUM_PATH}?q=${pad}`;
    const e = only([agwRequest(1, { HttpMethod: "POST", RequestUri: target })]);
    expect(ids(e)).toContain(HAFNIUM);
    expect(ids(combined("POST", target, 200))).toContain(HAFNIUM);
  });

  it("does not match a hit past the bound, as the combined log does not", () => {
    const target = `/p?q=${pad}&u=${HAFNIUM_PATH}`;
    const e = only([agwRequest(1, { HttpMethod: "POST", RequestUri: target })]);
    expect(ids(e)).not.toContain(HAFNIUM);
    expect(ids(combined("POST", target, 200))).not.toContain(HAFNIUM);
  });
});

// protects=a matched row keeps its own bounded identity; fails_when=the key passes the aggKey bound
// or a matched request shares a key with an unmatched one; no_claim=re-grade pairing (see
// sigmaRegradeAppGateway.test.ts).
describe("the grouping key of a matched row (#3719 S5)", () => {
  it("is re-bounded with the rule ids inside it, and differs from an unmatched sibling", () => {
    const path = `/${"a".repeat(450)}`;
    const [hit, miss] = parse([
      agwRequest(1, { HttpMethod: "POST", RequestUri: path, RequestQuery: `u=${HAFNIUM_PATH}` }),
      agwRequest(2, { HttpMethod: "POST", RequestUri: path, RequestQuery: "u=1" }),
    ]).events.sort((a, b) => ids(b).length - ids(a).length);
    expect(ids(hit)).toContain(HAFNIUM);
    expect(ids(miss)).toEqual([]);
    expect(hit.aggKey!.length).toBeLessThanOrEqual(400);
    expect(hit.aggKey).not.toBe(miss.aggKey);
  });
});

// protects=WAF rows stay the WAF's own verdict; fails_when=a WAF row is Sigma-graded, labelled or
// stamped; no_claim=the access row of the same transaction (graded, see S7).
describe("WAF rows (#3719 AC 11, S7)", () => {
  it("never carry a Sigma match, even when their URI matches a web-server rule", () => {
    const r = parse([agwWaf(1, { RequestUri: HAFNIUM_PATH })]);
    const [waf] = r.events;
    expect(waf.sources).toEqual(["Azure WAF"]);
    expect(waf.description).not.toMatch(/Sigma/);
    expect(waf.message ?? "").not.toMatch(/Sigma rule:/);
    expect(waf.canonical?.producer.ruleVersions ?? []).toEqual([]);
    expect(waf.severity).toBe("Medium");
  });

  it("a WAF-blocked HAFNIUM request answered 403 is vetoed and keeps its Medium from the WAF", () => {
    const r = parse([
      agwRequest(1, { HttpMethod: "POST", RequestUri: HAFNIUM_PATH, HttpStatus: 403 }),
      agwWaf(1, { RequestUri: HAFNIUM_PATH, Action: "Blocked" }),
    ]);
    const access = r.events.find((e) => e.sources?.includes("Azure Application Gateway"))!;
    expect(access.severity).toBe("Medium");
    expect(entry(access, HAFNIUM)).toMatchObject({ graded: false });
    expect(access.message).toContain(WEB_VETO_NOTE);
  });
});
