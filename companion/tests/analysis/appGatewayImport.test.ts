import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { agwJoinOverflowRows, parseAppGateway } from "../../src/analysis/appGatewayImport.js";
import { createAgwJoinLearner } from "../../src/analysis/appGatewayJoin.js";
import { cloudRecordIdentity } from "../../src/analysis/cloudRecordIdentity.js";
import { canonicalEventEnvelopeSchema } from "../../src/analysis/canonicalEvent.js";
import { webBlockSchema } from "../../src/analysis/canonicalWeb.js";
import { applyToForensicEvent, runTagger } from "../../src/analysis/tagger.js";
import { createAttackRows } from "../../src/analysis/webAttackVariants.js";
import { MAX_ATTACK_VARIANTS } from "../../src/analysis/webRequestDecode.js";
import { compileText } from "../../src/analysis/taggerStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import {
  accessRow,
  ATTACKER,
  blobRecord,
  diagAccessRow,
  diagWafRow,
  jsonl,
  wafRow,
} from "../helpers/appGatewayFixtures.js";

// #3692 — App Gateway access rows as web requests, WAF rows as detections, joined per transaction.

const rowsOf = (text: string) => parseAppGateway(text, { aggregate: false }).events;

describe("App Gateway access rows (#3692)", () => {
  it("map to a web-request row with the client as source address and IOC", () => {
    const r = parseAppGateway(jsonl([accessRow(1)]), { aggregate: false });
    const [row] = r.events;
    expect(row.severity).toBe("Info");
    expect(row.description).toMatch(/^GET \/index\.aspx -> 200 \(1500b\) \(host app\.example\.com\)/);
    expect(row.srcIp).toBe(ATTACKER);
    expect(row.sources).toEqual(["Azure Application Gateway"]);
    expect(row.canonical?.web).toMatchObject({ method: "GET", statusCode: 200, host: "app.example.com" });
    expect(row.canonical?.network?.source).toEqual({ address: ATTACKER, provenance: "edge-observed" });
    expect(r.iocs).toContainEqual(expect.objectContaining({ type: "ip", value: ATTACKER }));
    expect(row.message).toMatch(/backend 10\.0\.1\.4:80/);
  });

  it("access-denied is Low; an attack-shaped query is Medium T1190 even without WAF rows", () => {
    const [denied] = rowsOf(jsonl([accessRow(1, { HttpStatus: 403 })]));
    expect(denied.severity).toBe("Low");
    const [sqli] = rowsOf(
      jsonl([accessRow(2, { RequestQuery: "id=1' UNION SELECT password FROM users--" })]),
    );
    expect(sqli.severity).toBe("Medium");
    expect(sqli.mitreTechniques).toContain("T1190");
    expect(sqli.description).toMatch(/\[web-attack: /);
  });

  it("a record with no request line is an Info connection row with no HTTP claim", () => {
    const [row] = rowsOf(
      jsonl([
        accessRow(1, {
          HttpMethod: "",
          RequestUri: "",
          HttpStatus: 400,
          ErrorInfo: "ERRORINFO_INVALID_REQUEST",
        }),
      ]),
    );
    expect(row.severity).toBe("Info");
    expect(row.description).toMatch(
      /connection without a request line .*status 400.*ERRORINFO_INVALID_REQUEST/,
    );
    expect(row.canonical).toBeUndefined();
  });

  it("an unparseable client address is no source address and no IOC", () => {
    const r = parseAppGateway(jsonl([accessRow(1, { ClientIp: "999.1.1.1" })]), { aggregate: false });
    expect(r.events[0].srcIp).toBeUndefined();
    expect(r.iocs.some((i) => i.type === "ip")).toBe(false);
  });

  it("aggregates a scanner's identical requests into one counted row", () => {
    const rows = Array.from({ length: 1000 }, (_, i) =>
      accessRow(i, { HttpMethod: "POST", RequestUri: "/admin/Default.aspx" }),
    );
    const r = parseAppGateway(jsonl(rows));
    expect(r.events).toHaveLength(1);
    expect(r.events[0].count).toBe(1000);
  });
});

describe("App Gateway WAF rows (#3692)", () => {
  it("grade by rule: attack Medium, anomaly score Low, protocol Low, Bot Manager Info", () => {
    const rows = rowsOf(
      jsonl([
        wafRow(1),
        wafRow(2, {
          RuleId: "949110",
          Message: "Inbound Anomaly Score Exceeded (Total Score: 23)",
          Action: "Detected",
        }),
        wafRow(3, { RuleId: "920350", Message: "Host header is a numeric IP address" }),
        wafRow(4, { RuleSetType: "Microsoft_BotManagerRuleSet", RuleId: "300700", Message: "Other bots" }),
      ]),
    );
    expect(rows.map((r) => r.severity)).toEqual(["Medium", "Low", "Low", "Info"]);
    expect(rows[0].description).toMatch(
      /^WAF Matched rule 942100 \(SQLi\): SQL Injection Attack .* from 203\.0\.113\.50$/,
    );
    expect(rows[0].sources).toEqual(["Azure WAF"]);
    expect(rows[0].message).toMatch(/data: \{1' or '1'='1/);
  });

  it("anomaly rows with different scores fold into one row: the key is the rule, not the message", () => {
    const rows = [23, 41, 84].map((s, i) =>
      wafRow(i, {
        RuleId: "949110",
        Message: `Inbound Anomaly Score Exceeded (Total Score: ${s})`,
        Action: "Detected",
      }),
    );
    const r = parseAppGateway(jsonl(rows));
    expect(r.events).toHaveLength(1);
    expect(r.events[0].count).toBe(3);
  });

  it("noise rules from 1,000 scanner requests fold to one row per rule", () => {
    const rows = Array.from({ length: 1000 }, (_, i) => [
      wafRow(i, { RuleId: "920350", Message: "Host header is a numeric IP address" }),
      wafRow(i, { RuleSetType: "Microsoft_BotManagerRuleSet", RuleId: "300300", Message: "HTTP clients" }),
    ]).flat();
    expect(parseAppGateway(jsonl(rows)).events).toHaveLength(2);
  });

  it("the tagger may not raise a WAF row from the attacker payload it quotes", () => {
    const rules = compileText(
      readFileSync(fileURLToPath(new URL("../../data/tags.yaml", import.meta.url)), "utf8"),
    );
    const [row] = rowsOf(
      jsonl([
        wafRow(1, {
          RuleId: "920350",
          Message: "Host header is a numeric IP address",
          DetailedData:
            "vssadmin create shadow /for=C: then copy ntds.dit; mimikatz sekurlsa::logonpasswords",
        }),
      ]),
    );
    const event = {
      ...row,
      id: "e1",
      relatedFindingIds: [],
      sourceScreenshots: [],
    } as unknown as ForensicEvent;
    const hit = runTagger([event], rules).perEvent[0];
    // The bait really matches a graded shipped rule, so the guard is what holds the grade.
    expect(hit?.severity && hit.severity !== "Info").toBeTruthy();
    expect(applyToForensicEvent(event, hit).severity).toBe("Low");
  });
});

describe("App Gateway access ↔ WAF join in one upload (#3692)", () => {
  it("a 2xx answered to a request the WAF matched with an attack rule and did not block is High", () => {
    const rows = rowsOf(jsonl([wafRow(5), accessRow(5), accessRow(6)]));
    const joined = rows.find((r) => r.description.includes("[waf:"))!;
    expect(joined.severity).toBe("High");
    expect(joined.description).toMatch(/\[waf: matched, not blocked: SQLi — answered 2xx\]/);
    expect(joined.mitreTechniques).toContain("T1190");
    // The clean request of the same client and path is untouched.
    const clean = rows.find(
      (r) => r.srcIp === ATTACKER && !r.description.includes("[waf:") && !r.description.startsWith("WAF"),
    );
    expect(clean?.severity).toBe("Info");
  });

  it("joins whatever the record order (WAF after access)", () => {
    const rows = rowsOf(jsonl([accessRow(5), wafRow(5)]));
    expect(rows.find((r) => r.description.includes("[waf:"))?.severity).toBe("High");
  });

  it("a blocked transaction is shown, not graded up", () => {
    const rows = rowsOf(jsonl([wafRow(5, { Action: "Blocked" }), accessRow(5, { HttpStatus: 403 })]));
    const row = rows.find((r) => r.description.includes("[waf:"))!;
    expect(row.description).toMatch(/\[waf: blocked: SQLi\]/);
    expect(row.severity).toBe("Medium");
  });

  it("a WAF-matched request never folds into a clean sibling on the same path", () => {
    const r = parseAppGateway(jsonl([wafRow(5), accessRow(5), accessRow(6), accessRow(7)]));
    const access = r.events.filter((e) => !e.description.startsWith("WAF"));
    expect(access).toHaveLength(2);
    expect(r.joined).toBe(1);
  });

  it("joins the legacy AzureDiagnostics table, which holds both categories", () => {
    const r = parseAppGateway(
      jsonl([diagWafRow(1, "932100", "Matched"), { ...diagAccessRow(1), httpStatus_d: 200 }]),
      {
        aggregate: false,
      },
    );
    const access = r.events.find((e) => e.description.startsWith("[waf:"))!;
    expect(access.severity).toBe("High");
    expect(access.description).toMatch(/RCE/);
  });

  it("joins the diagnostic-settings export shape", () => {
    const r = parseAppGateway(JSON.stringify({ records: [blobRecord("waf", 1), blobRecord("access", 1)] }), {
      aggregate: false,
    });
    expect(r.accessRecords).toBe(1);
    expect(r.wafRecords).toBe(1);
    expect(r.events.find((e) => e.description.startsWith("[waf:"))?.description).toMatch(/path traversal/);
  });

  it("does not join across gateways: the transaction id is per gateway", () => {
    const rows = rowsOf(jsonl([wafRow(5, { _ResourceId: "/subscriptions/x/other-gw" }), accessRow(5)]));
    expect(rows.some((r) => r.description.includes("[waf:"))).toBe(false);
  });

  it("counts records of other kinds without reading them", () => {
    const r = parseAppGateway(
      jsonl([accessRow(1), { Category: "ApplicationGatewayPerformanceLog", healthyHostCount_d: 1 }]),
    );
    expect(r.unrecognized).toBe(1);
  });
});

describe("App Gateway join review fixes (#3692 code review)", () => {
  it("an explicit custom-rule Allow on an attack-matched 2xx is shown, not graded High", () => {
    const rows = rowsOf(
      jsonl([
        wafRow(5),
        wafRow(5, { RuleSetType: "", RuleId: "AllowPartner", Action: "Allowed" }),
        accessRow(5),
      ]),
    );
    const row = rows.find((r) => r.description.includes("[waf:"))!;
    expect(row.description).toMatch(/\[waf: allowed by a custom rule: SQLi\]/);
    expect(row.severity).toBe("Medium");
  });

  it("a transaction id with no gateway joins nothing and has no provider identity", () => {
    const noGw = { _ResourceId: undefined };
    const rows = rowsOf(jsonl([wafRow(5, noGw), accessRow(5, noGw)]));
    expect(rows.some((r) => r.description.includes("[waf:"))).toBe(false);
    expect(cloudRecordIdentity("azure-app-gateway", accessRow(5, noGw)).hashIdentified).toBe(true);
  });

  it("a join past its bound is counted and disclosed as a Low row", () => {
    const learner = createAgwJoinLearner(1);
    learner.add([wafRow(1), wafRow(2), wafRow(3)]);
    const join = learner.finish();
    expect(join.verdicts.size).toBe(1);
    expect(join.overflow).toBe(1); // the overflow count is bounded too: a floor, shown with "+"
    const [row] = agwJoinOverflowRows(join, [accessRow(1)]);
    expect(row.severity).toBe("Low");
    expect(row.description).toMatch(/1\+ WAF transaction\(s\) past the join bound \(1\)/);
    expect(agwJoinOverflowRows({ ...join, overflow: 0 }, [])).toEqual([]);
  });
});

describe("App Gateway negative HttpStatus (#3864)", () => {
  it("imports a row with HttpStatus -1 as a row with no status, next to a normal row", () => {
    const rows = rowsOf(jsonl([accessRow(1, { HttpStatus: -1 }), accessRow(2, { HttpStatus: 200 })]));
    expect(rows).toHaveLength(2);
    const [bad] = rows;
    expect(rows.map((r) => r.canonical?.web?.statusCode).sort()).toEqual([200, undefined]);
    expect(bad.description).not.toMatch(/-> -1/);
    for (const row of rows) {
      expect(webBlockSchema.safeParse(row.canonical?.web).success).toBe(true);
      expect(canonicalEventEnvelopeSchema.safeParse(row.canonical).success).toBe(true);
    }
  });

  it("a connection row with HttpStatus -1 shows no status", () => {
    const [row] = rowsOf(jsonl([accessRow(1, { HttpMethod: "", RequestUri: "", HttpStatus: -1 })]));
    expect(row.description).not.toMatch(/status -1/);
    expect(row.aggKey).not.toMatch(/\|-1\|/);
  });
});

describe("App Gateway attack payloads (#4159)", () => {
  const ALTER = "id=1';ALTER TABLE users RENAME COLUMN a TO b;--";
  const union = (n: number) => `id=1' UNION SELECT c${n} FROM users--`;
  const page = (n: number, query: string, over = {}) =>
    accessRow(n, { RequestUri: "/page", RequestQuery: query, ...over });
  const requests = (rows: { count?: number }[]) => rows.reduce((n, r) => n + (r.count ?? 1), 0);
  const isOverflow = (r: { description: string }) => r.description.includes("[overflow: more than 64 ");

  it("a stacked command that changes the database structure is a Medium row of its own", () => {
    const { events } = parseAppGateway(jsonl([page(1, "id=1' OR 1=1--"), page(2, ALTER), page(3, ALTER)]));
    expect(events).toHaveLength(2);
    const alter = events.find((e) => e.description.includes("ALTER"));
    expect(alter).toMatchObject({ severity: "Medium", count: 2 });
    expect(alter?.mitreTechniques).toContain("T1190");
    expect(alter?.description).toMatch(/^\[web-attack: sqli\]/);
  });

  it("gives each dropped table its own Medium row (#4217)", () => {
    const { events } = parseAppGateway(
      jsonl(["users", "orders"].map((t, i) => page(i, `id=1;DROP TABLE ${t}`))),
    );
    expect(events).toHaveLength(2);
    for (const table of ["users", "orders"]) {
      const row = events.find((e) => e.description.includes(`DROP TABLE ${table}`));
      expect(row?.severity).toBe("Medium");
    }
  });

  it("gives each web-shell command on one page its own Medium row (#4232)", () => {
    const { events } = parseAppGateway(
      jsonl(["whoami", "net%20user"].map((c, i) => page(i, `cmd=cmd%20/c%20${c}`))),
    );
    expect(events).toHaveLength(2);
    for (const command of ["whoami", "net%20user"]) {
      const row = events.find((e) => e.description.includes(`cmd=cmd%20/c%20${command}`));
      expect(row?.severity).toBe("Medium");
      expect(row?.mitreTechniques).toContain("T1190");
    }
  });

  it("gives each folder a web-shell command lists its own Medium row (#4247)", () => {
    const { events } = parseAppGateway(
      jsonl(["/var/www", "/home"].map((d, i) => page(i, `cmd=cd%20${d}%20%26%26%20ls%20-la`))),
    );
    expect(events).toHaveLength(2);
    for (const folder of ["/var/www", "/home"]) {
      const row = events.find((e) => e.description.includes(`cmd=cd%20${folder}%20`));
      expect(row?.severity).toBe("Medium");
      expect(row?.mitreTechniques).toContain("T1190");
    }
  });

  it("gives each folder joined to a command with one & its own Medium row (#4257)", () => {
    const { events } = parseAppGateway(
      jsonl(["inetpub", "backup"].map((d, i) => page(i, `cmd=cd%20/d%20C:%5C${d}%20%26%20dir`))),
    );
    expect(events).toHaveLength(2);
    for (const folder of ["inetpub", "backup"]) {
      const row = events.find((e) => e.description.includes(`cmd=cd%20/d%20C:%5C${folder}%20%26%20dir`));
      expect(row?.severity).toBe("Medium");
      expect(row?.mitreTechniques).toContain("T1190");
    }
  });

  it("the status and the WAF verdict stay beside the attack mark and do not change it", () => {
    for (const status of [403, 404, 500]) {
      const [row] = rowsOf(jsonl([page(1, ALTER, { HttpStatus: status })]));
      expect(row.severity).toBe("Medium");
    }
    const rows = rowsOf(jsonl([page(1, ALTER, { HttpStatus: 403 }), wafRow(1, { Action: "Blocked" })]));
    const row = rows.find((r) => r.description.includes("ALTER"));
    expect(row?.severity).toBe("Medium");
    expect(row?.description).toContain("[waf: blocked: SQLi]");
    expect(row?.description).toContain("[web-attack: sqli]");
  });

  it("64 payloads on one page are rows of their own and the rest share one that says so", () => {
    const sent = [...Array.from({ length: 200 }, (_, i) => page(i, union(i))), page(200, union(3))];
    const { events } = parseAppGateway(jsonl(sent));
    expect(events).toHaveLength(MAX_ATTACK_VARIANTS + 1);
    expect(requests(events)).toBe(201);
    const shared = events.filter(isOverflow);
    expect(shared).toHaveLength(1);
    expect(shared[0].count).toBe(200 - MAX_ATTACK_VARIANTS);
    expect(events.find((e) => e.description.includes("SELECT c3 "))?.count).toBe(2);
  });

  it("the limit is for each page", () => {
    const sent = ["/a", "/b"].flatMap((uri, p) =>
      Array.from({ length: MAX_ATTACK_VARIANTS }, (_, i) => page(p * 100 + i, union(i), { RequestUri: uri })),
    );
    const { events } = parseAppGateway(jsonl(sent));
    expect(events).toHaveLength(2 * MAX_ATTACK_VARIANTS);
    expect(events.some(isOverflow)).toBe(false);
  });

  it("a request the WAF let through stays a High row past the limit", () => {
    const sent = Array.from({ length: 80 }, (_, i) => page(i, union(i)));
    const { events } = parseAppGateway(jsonl([...sent, page(500, union(500)), wafRow(500)]));
    const high = events.filter((e) => e.severity === "High");
    expect(high).toHaveLength(1);
    expect(high[0].count ?? 1).toBe(1);
    expect(high[0].description).toContain("SELECT c500 ");
  });

  it("has one limit for a file read in batches", () => {
    const attackRows = createAttackRows();
    const batch = (from: number) =>
      parseAppGateway(jsonl(Array.from({ length: 50 }, (_, i) => page(from + i, union(from + i)))), {
        attackRows,
        rowsOnly: true,
        aggregate: false,
      }).mapped ?? [];
    const keys = [...batch(0), ...batch(50)].map((r) => r.aggKey);
    expect(new Set(keys).size).toBe(MAX_ATTACK_VARIANTS + 1);
  });
});

describe("App Gateway: a password parameter in either position (#4272)", () => {
  const gradeOf = (query: string) => {
    const [row] = rowsOf(jsonl([accessRow(1, { RequestUri: "/login", RequestQuery: query })]));
    return [row.severity, row.mitreTechniques.includes("T1552.001")];
  };

  it.each([
    ["short", ["Pass", "w0rd1"].join(""), ["Info", false]],
    ["long", ["Summer", "2024Abc"].join(""), ["Medium", true]],
  ])("grades a %s value the same in both orders", (_name, value, expected) => {
    expect(gradeOf(`password=${value}&page=2`)).toEqual(expected);
    expect(gradeOf(`page=2&password=${value}`)).toEqual(expected);
  });
});
