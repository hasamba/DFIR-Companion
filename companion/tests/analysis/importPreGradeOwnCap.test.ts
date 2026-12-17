import { describe, it, expect, afterEach, vi } from "vitest";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import {
  currentImportPreGrader,
  runInImportPreGrade,
  runWithoutImportPreGrade,
} from "../../src/analysis/importPreGradeScope.js";
import { compileRuleset } from "../../src/analysis/taggerRules.js";
import { applySeverityFloor } from "../../src/analysis/severityFloor.js";
import { parseAzureDns } from "../../src/analysis/azureDnsImport.js";
import { parseThorReport } from "../../src/analysis/thorImport.js";
import { parseGoogleWorkspaceReport } from "../../src/analysis/googleWorkspaceParse.js";
import { parseFortigateLog } from "../../src/analysis/fortigateImport.js";
import { importWindowsLogFileLogged } from "../../src/routes/importWindowsLogStream.js";
import type { SettleContext } from "../../src/routes/routeSettleDeps.js";
import type { ImportBase } from "../../src/routes/context.js";

// #3746: four importers pick their kept rows with their OWN cap, so the shared aggregator's import-time
// pre-grade (#3727) never ran for them. Azure DNS and THOR needed the grade before their own cut;
// Google Workspace and the firewall/VPN importers already end in the shared aggregator — their tests
// lock that in. Synthetic data only: .example.test names, 10.x / 203.0.113.x addresses.

const RULES = compileRuleset({
  c2_lookup: {
    any: [{ field: "description", contains: "c2-beacon.example.test" }],
    severity: "High",
    mitre: ["T1071.004"],
    tags: ["c2"],
  },
  rubeus: {
    any: [{ field: "description", contains: "rubeus" }],
    severity: "High",
    mitre: ["T1558"],
    tags: ["kerberos"],
  },
  gws_actor: {
    any: [{ field: "description", contains: "mallory@example.test" }],
    severity: "High",
    tags: ["gws"],
  },
  fw_dst: {
    any: [{ field: "dstIp", equals: "203.0.113.250" }],
    severity: "High",
    tags: ["fw"],
  },
});
const grader = createPreGrader(RULES);
const scoped = <T>(fn: () => T): Promise<T> => runInImportPreGrade(grader, async () => fn());

// ───────────────────────────── Azure DNS ─────────────────────────────

const iso = (sec: number) => new Date(Date.UTC(2026, 0, 2, 3, 0, sec)).toISOString();
function asim(query: string, sec: number): string {
  return JSON.stringify({
    TimeGenerated: iso(sec),
    EventCount: 1,
    EventType: "Query",
    EventSubType: "request",
    EventProduct: "DNS Server",
    EventVendor: "Microsoft",
    SrcIpAddr: "10.0.2.13",
    DstIpAddr: "10.0.1.10",
    DnsQuery: query,
    DnsQueryType: 1,
    DnsQueryTypeName: "A",
    DnsResponseName: "[]",
    Type: "ASimDnsActivityLogs",
  });
}
// One lookup of the rule's domain, timed first, then N ordinary ones: an all-Info cut keeps the latest.
const dnsExport = (n: number) =>
  [
    asim("c2-beacon.example.test", 0),
    ...Array.from({ length: n }, (_, i) => asim(`host${i}.example.test`, i + 1)),
  ].join("\n");
const c2 = <E extends { description: string }>(events: E[]) =>
  events.find((e) => e.description.includes("c2-beacon"));

describe("Azure DNS grades with the tagger's rules before its own cap (#3746)", () => {
  it("without a scope the rule's lookup group is cut at the cap (the defect)", () => {
    const out = parseAzureDns(dnsExport(5), { maxEvents: 5 });
    expect(out.kept).toBe(5);
    expect(c2(out.events)).toBeUndefined();
  });

  it("inside an import scope the group is raised first, so it survives the cap", async () => {
    const out = await scoped(() => parseAzureDns(dnsExport(5), { maxEvents: 5 }));
    const kept = c2(out.events);
    expect(kept?.severity).toBe("High");
    expect(kept?.mitreTechniques).toContain("T1071.004");
    expect(kept?.taggerRaisedFrom).toBe("Info");
    expect(out.kept).toBe(5);
    // The queried-domain IOC cites the kept row, since the cut kept it.
    expect(out.iocs.find((c) => c.value === "c2-beacon.example.test")?.sourceAggKeys?.length).toBe(1);
  });

  it("survives a floor applied after the parse; an all-Info file keeps its ordinary rows", async () => {
    const out = await scoped(() => parseAzureDns(dnsExport(3)));
    const floored = applySeverityFloor(out.events, "Medium");
    // One rule hit does not make an ungraded (all-Info) file count as graded: the floor stays inactive.
    expect(floored).toHaveLength(4);
    expect(c2(floored)?.severity).toBe("High");
  });

  it("a held import (runWithoutImportPreGrade) grades nothing", async () => {
    const out = await runWithoutImportPreGrade(async () => parseAzureDns(dnsExport(5), { maxEvents: 5 }));
    expect(c2(out.events)).toBeUndefined();
  });
});

// ───────────────────────────── THOR ─────────────────────────────

function thor(i: number, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    time: `2026-06-03T09:${String(10 + i).padStart(2, "0")}:00Z`,
    hostname: "WS-01",
    level: "Notice",
    module: "Filescan",
    message: `Suspicious file ${i}`,
    file: `C:\\Users\\Public\\tool${i}.exe`,
    reason_1: `YARA rule Generic_${i}`,
    ...over,
  };
}
const lines = (rows: Record<string, unknown>[]) => rows.map((r) => JSON.stringify(r)).join("\n");
const rubeus = (i: number, over: Record<string, unknown> = {}) =>
  thor(i, {
    message: "Suspicious file rubeus",
    file: "C:\\Users\\Public\\rubeus.exe",
    reason_1: "YARA rule HackTool_Rubeus",
    ...over,
  });

describe("THOR grades with the tagger's rules before its own cap (#3746)", () => {
  const report = lines([thor(1), thor(2), thor(3), rubeus(9)]);

  it("without a scope the rule's finding is cut at the cap (the defect)", () => {
    const out = parseThorReport(report, { maxEvents: 3 });
    expect(out.events.some((e) => e.description.includes("rubeus"))).toBe(false);
  });

  it("inside an import scope the finding is raised first, so it survives the cap", async () => {
    const out = await scoped(() => parseThorReport(report, { maxEvents: 3 }));
    const kept = out.events.find((e) => e.description.includes("rubeus"));
    expect(kept?.severity).toBe("High");
    expect(kept?.mitreTechniques).toContain("T1558");
    expect(kept?.taggerRaisedFrom).toBe("Medium");
    expect(kept?.path).toBe("C:\\Users\\Public\\rubeus.exe");
  });

  it("a collapsed duplicate pair is graded once, as the stored representative", async () => {
    const out = await scoped(() => parseThorReport(lines([rubeus(1), rubeus(2), thor(3)]), { maxEvents: 1 }));
    expect(out.events).toHaveLength(1);
    expect(out.events[0].count).toBe(2);
    expect(out.events[0].severity).toBe("High");
  });

  it("a self-scan row (the collector's own tooling) is not lifted over a real finding", async () => {
    const tooling = rubeus(1, { file: "C:\\Program Files\\Velociraptor\\Tools\\rubeus.exe" });
    const out = await scoped(() => parseThorReport(lines([tooling, thor(2)]), { maxEvents: 1 }));
    expect(out.events).toHaveLength(1);
    expect(out.events[0].description).toContain("Suspicious file 2");
  });
});

// ───────────────────────────── Google Workspace (already covered) ─────────────────────────────

function gwsLogin(i: number, email: string): Record<string, unknown> {
  return {
    kind: "admin#reports#activity",
    id: {
      time: `2026-05-02T10:${String(i).padStart(2, "0")}:00.000Z`,
      uniqueQualifier: `${i}`,
      applicationName: "login",
      customerId: "C01abc",
    },
    actor: { email, profileId: `${1000 + i}` },
    ipAddress: `203.0.113.${10 + i}`,
    events: [{ type: "login", name: "login_success", parameters: [] }],
  };
}

describe("Google Workspace ends in the shared aggregator, so its cap already sees the grade (#3746)", () => {
  const report = JSON.stringify([
    gwsLogin(1, "mallory@example.test"),
    ...[2, 3, 4].map((i) => gwsLogin(i, `user${i}@example.test`)),
  ]);
  const mallory = <E extends { description: string }>(events: E[]) =>
    events.find((e) => e.description.includes("mallory@example.test"));

  it("without a scope the rule's row is cut at the cap", () => {
    expect(mallory(parseGoogleWorkspaceReport(report, { maxEvents: 3 }).events)).toBeUndefined();
  });

  it("inside an import scope the row is raised and kept", async () => {
    const out = await scoped(() => parseGoogleWorkspaceReport(report, { maxEvents: 3 }));
    const kept = mallory(out.events);
    expect(kept?.severity).toBe("High");
    expect(kept?.taggerRaisedFrom).toBeDefined();
  });
});

// ───────────────────────────── FortiGate firewall/VPN (already covered) ─────────────────────────────

const DEV = 'devname="FGT-EDGE-01" devid="FG100FTK00000001" vd="root"';
function traffic(sec: number, dst: string): string {
  const d = new Date(Date.UTC(2026, 10, 30, 10, 0, sec));
  const t = d.toISOString();
  return (
    `date=${t.slice(0, 10)} time=${t.slice(11, 19)} ${DEV} eventtime=${d.getTime()}000000 tz="+0000" ` +
    `logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.20.30.40 srcport=51234 ` +
    `srcintf="port2" dstip=${dst} dstport=443 dstintf="wan1" sessionid=${4400 + sec} proto=6 action="close" ` +
    `policyid=12 service="HTTPS" sentbyte=2140 rcvdbyte=18324`
  );
}

describe("FortiGate ends in the shared aggregator, so its cap already sees the grade (#3746)", () => {
  const log = [
    traffic(1, "203.0.113.250"),
    traffic(2, "203.0.113.12"),
    traffic(3, "203.0.113.13"),
    traffic(4, "203.0.113.14"),
  ].join("\n");
  const hit = <E extends { dstIp?: string }>(events: E[]) => events.find((e) => e.dstIp === "203.0.113.250");

  it("without a scope the rule's row is cut at the cap", () => {
    expect(hit(parseFortigateLog(log, { maxEvents: 3 }).events)).toBeUndefined();
  });

  it("inside an import scope the row is raised and kept", async () => {
    const out = await scoped(() => parseFortigateLog(log, { maxEvents: 3 }));
    expect(hit(out.events)?.severity).toBe("High");
  });
});

// ───────────────────────────── the disk-streamed Azure DNS entry ─────────────────────────────

describe("a large Azure DNS file read from disk opens the import scope (#3746)", () => {
  afterEach(() => {
    delete process.env.TAGGER_AUTO;
    delete process.env.TAGGER_SCOPE;
  });
  const taggerStore = {
    snapshot: vi.fn(async () => ({
      text: "x",
      ruleset: { ...RULES, source: "user" as const },
      label: undefined,
    })),
  };
  function ctxSeeing(seen: Record<string, boolean>): SettleContext {
    const pipeline = {
      importWindowsLogFile: async (_c: string, kind: string) => {
        seen[kind] = !!currentImportPreGrader();
        return {} as never;
      },
    };
    const log = { info: () => {}, warn: () => {}, error: () => {}, debug: () => {} };
    return { options: { pipeline, taggerStore }, serverLogger: log } as unknown as SettleContext;
  }
  const base = { label: "x", idPrefix: "z", importedAt: "2026-01-01T00:00:00Z" } as ImportBase;

  it("grades an Azure DNS file, and leaves the other disk kinds as they were", async () => {
    const seen: Record<string, boolean> = {};
    const ctx = ctxSeeing(seen);
    await importWindowsLogFileLogged(ctx, "c1", "azuredns", "/nonexistent/a.jsonl", "a.jsonl", base);
    await importWindowsLogFileLogged(ctx, "c1", "siem", "/nonexistent/b.jsonl", "b.jsonl", base);
    expect(seen).toEqual({ azuredns: true, siem: true }); // every disk kind since #3752
  });

  it("no scope when the tagger is off; a held outer scope is honoured", async () => {
    const seen: Record<string, boolean> = {};
    process.env.TAGGER_AUTO = "false";
    await importWindowsLogFileLogged(ctxSeeing(seen), "c1", "azuredns", "/nonexistent/a.jsonl", "a", base);
    expect(seen.azuredns).toBe(false);
    delete process.env.TAGGER_AUTO;
    await runWithoutImportPreGrade(() =>
      importWindowsLogFileLogged(ctxSeeing(seen), "c1", "azuredns", "/nonexistent/a.jsonl", "a", base),
    );
    expect(seen.azuredns).toBe(false);
  });
});
