import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import { runInImportPreGrade } from "../../src/analysis/importPreGradeScope.js";
import { compileRuleset } from "../../src/analysis/taggerRules.js";
import {
  AZURE_DNS_INFO_GROUPS_MAX,
  AZURE_DNS_RULE_ADMITTED_MAX,
  createAzureDnsAggregator,
} from "../../src/analysis/azureDnsImport.js";
import { azureDnsOmissions } from "../../src/analysis/ingest/azureDnsImports.js";
import { parseSiemJsonLinesFile } from "../../src/analysis/siemJsonLinesFile.js";
import { parseEvtxXmlFile } from "../../src/analysis/evtxXmlFile.js";
import { parseAzureTrafficFile } from "../../src/analysis/azureTrafficFile.js";
import { egressRow, jsonl, netRow, pub } from "../helpers/azureTrafficFixtures.js";
import { gwsOAuthLifecycles, GWS_LIFECYCLES_MAX } from "../../src/analysis/gwsOAuthLifecycle.js";
import { gwsTakeoutLifecycles, GWS_TAKEOUT_MAX } from "../../src/analysis/gwsTakeout.js";
import { gwsDriveExposureRows, GWS_EXPOSURE_MAX } from "../../src/analysis/gwsDriveExposure.js";
import { parseGoogleWorkspaceReport } from "../../src/analysis/googleWorkspaceParse.js";
import type { MappedEvent } from "../../src/analysis/siemImport.js";

// #3752: cuts an importer makes BEFORE the shared aggregator's tagger pre-grade (#3727) — the disk
// parsers' path, the Azure DNS add-time group bound, and the three Google Workspace summary caps.
// Synthetic data only: .example.test names, 10.x / 203.0.113.x / 198.51.100.x addresses.

const RULES = compileRuleset({
  weekly_report: {
    any: [{ field: "commandLine", contains: "reportgen.exe -mode weekly" }],
    severity: "High",
    mitre: ["T1059"],
    tags: ["report"],
  },
  c2_lookup: {
    any: [{ field: "description", contains: "c2-beacon.example.test" }],
    severity: "High",
    tags: ["c2"],
  },
  watched_peer: {
    any: [{ field: "dstIp", equals: "203.0.113.50" }],
    severity: "High",
    tags: ["watched"],
  },
  c2_answer: {
    any: [{ field: "description", contains: "203.0.113.66" }],
    severity: "High",
    tags: ["c2"],
  },
  gws_mallory: {
    any: [{ field: "description", contains: "mallory" }],
    severity: "Critical",
    tags: ["gws"],
  },
});
const scoped = <T>(fn: () => T | Promise<T>): Promise<T> =>
  runInImportPreGrade(createPreGrader(RULES), async () => fn());
const nothingMatches = <T>(fn: () => T | Promise<T>): Promise<T> =>
  runInImportPreGrade(
    createPreGrader(
      compileRuleset({
        none: { any: [{ field: "description", contains: "no-such-text" }], severity: "High" },
      }),
    ),
    async () => fn(),
  );

let dir: string;
beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), "pregrade-cuts-"));
});
afterAll(async () => {
  await rm(dir, { recursive: true, force: true });
});
let n = 0;
async function fileOf(content: string, ext: string): Promise<string> {
  const path = join(dir, `f${n++}.${ext}`);
  await writeFile(path, content);
  return path;
}

// ───────────────────────────── disk-read parsers ─────────────────────────────

const at = (i: number) => new Date(Date.UTC(2026, 2, 1, 10, 0, i)).toISOString();
// Ordinary process starts first; the one a custom rule grades High comes last, so a Low cut drops it.
const commands = (count: number) => [
  ...Array.from({ length: count }, (_, i) => `C:\\Tools\\app${i}.exe --run ${i}`),
  "C:\\Tools\\reportgen.exe -mode weekly",
];
const sysmonLine = (cmd: string, i: number) =>
  JSON.stringify({
    "@timestamp": at(i),
    log_name: "Microsoft-Windows-Sysmon/Operational",
    computer_name: "WS-01",
    event_id: 1,
    event_data: { Image: cmd.split(" ")[0], CommandLine: cmd, ProcessId: String(100 + i) },
  });
const esc = (v: string) => v.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const sysmonXml = (cmd: string, i: number) =>
  `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>` +
  `<Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><TimeCreated SystemTime="${at(i)}"/>` +
  `<EventRecordID>${i + 1}</EventRecordID><Channel>Microsoft-Windows-Sysmon/Operational</Channel>` +
  `<Computer>WS-01</Computer></System><EventData><Data Name="Image">${esc(cmd.split(" ")[0])}</Data>` +
  `<Data Name="CommandLine">${esc(cmd)}</Data><Data Name="ProcessId">${100 + i}</Data></EventData></Event>`;
const weekly = <E extends { description: string; severity: string }>(events: E[]) =>
  events.find((e) => e.description.includes("reportgen.exe"));

describe("the disk-read parsers grade with the tagger's rules before their cap (#3752)", () => {
  it("SIEM JSON Lines: cut without a scope, kept High inside one", async () => {
    const path = await fileOf(commands(6).map(sysmonLine).join("\n") + "\n", "jsonl");
    const plain = await parseSiemJsonLinesFile(path, { maxEvents: 3 });
    expect(plain?.events).toHaveLength(3);
    expect(weekly(plain!.events)).toBeUndefined();
    const graded = await scoped(() => parseSiemJsonLinesFile(path, { maxEvents: 3 }));
    expect(graded?.events).toHaveLength(3);
    expect(weekly(graded!.events)?.severity).toBe("High");
    expect(weekly(graded!.events)?.taggerRaisedFrom).toBeDefined();
  });

  it("Windows Event XML: cut without a scope, kept High inside one", async () => {
    const path = await fileOf(`<Events>${commands(6).map(sysmonXml).join("\n")}</Events>`, "xml");
    expect(weekly((await parseEvtxXmlFile(path, { maxEvents: 3 })).events)).toBeUndefined();
    const graded = await scoped(() => parseEvtxXmlFile(path, { maxEvents: 3 }));
    expect(weekly(graded.events)?.severity).toBe("High");
  });

  it("Azure traffic analytics: the file read grades the flow before its own cut (#3753's grade, this scope)", async () => {
    const flows = [
      egressRow([pub("203.0.113.50", 1000, 500)], { FlowStartTime: "2026-01-10T02:01:00.000Z" }),
      ...Array.from({ length: 3 }, (_, i) =>
        netRow({ DestIp: `10.20.3.${i + 1}`, FlowStartTime: `2026-01-10T02:2${i}:00.000Z` }),
      ),
    ];
    const path = await fileOf(jsonl(flows), "jsonl");
    const peer = (events: { dstIp?: string; severity: string }[]) =>
      events.find((e) => e.dstIp === "203.0.113.50");
    expect(peer((await parseAzureTrafficFile(path, { maxEvents: 3 })).events)).toBeUndefined();
    const graded = await scoped(() => parseAzureTrafficFile(path, { maxEvents: 3 }));
    expect(peer(graded.events)?.severity).toBe("High");
  });
});

// ───────────────────────────── Azure DNS add-time bound ─────────────────────────────

const dnsIso = (sec: number) => new Date(Date.UTC(2026, 0, 2, 3, 0, 0) + sec * 1000).toISOString();
function asim(query: string, sec: number, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    TimeGenerated: dnsIso(sec),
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
    ...over,
  };
}
// The Info bound filled with ordinary lookups, then `tail`.
function dnsRun(tail: Record<string, unknown>[], maxEvents = 50) {
  const agg = createAzureDnsAggregator({ maxEvents });
  for (let i = 0; i < AZURE_DNS_INFO_GROUPS_MAX; i++) agg.add(asim(`host${i}.example.test`, i % 3600));
  for (const r of tail) agg.add(r);
  return agg.finish();
}
const overflowTail = [
  asim("late1.example.test", 1),
  asim("late2.example.test", 2),
  asim("c2-beacon.example.test", 3, { EventCount: 5 }),
  asim("late3.example.test", 4),
];
const hit = <E extends { description: string }>(events: E[], text: string) =>
  events.find((e) => e.description.includes(text));

// Each test fills the real 90,000-group bound (~5 s here): room for a slow CI shard.
describe(
  "Azure DNS grades an over-bound lookup group before dropping it (#3752)",
  { timeout: 90_000 },
  () => {
    it("without a scope the rule's group is dropped at add time (the defect)", () => {
      const out = dnsRun(overflowTail);
      expect(hit(out.events, "c2-beacon")).toBeUndefined();
      expect(out.overflowInfo).toBe(8);
      expect(out.overflowUngraded).toBeUndefined(); // no scope: nothing to disclose beyond today's note
    });

    it("inside a scope the raised group is admitted, weighted, and survives the cap; the rest are counted as before", async () => {
      const out = await scoped(() => dnsRun(overflowTail));
      const kept = hit(out.events, "c2-beacon");
      expect(kept?.severity).toBe("High");
      expect(kept?.taggerRaisedFrom).toBe("Info");
      expect(kept?.count).toBe(5);
      expect(out.overflowInfo).toBe(3);
      expect(out.groups).toBe(AZURE_DNS_INFO_GROUPS_MAX + 1);
    });

    it("a repeated lookup is graded on each answer set, not skipped once one set missed", async () => {
      const answered = (answer: string, sec: number) =>
        asim("cdn.example.test", sec, {
          DnsResponseName: JSON.stringify([{ RData: answer }]),
          DnsResponseCode: 0,
          DnsResponseCodeName: "NOERROR",
        });
      const out = await scoped(() => dnsRun([answered("10.9.9.9", 1), answered("203.0.113.66", 2)]));
      expect(hit(out.events, "cdn.example.test")?.severity).toBe("High");
    });

    it("rule-admitted groups have their own bound", async () => {
      const tail = Array.from({ length: AZURE_DNS_RULE_ADMITTED_MAX + 2 }, (_, i) =>
        asim(`n${i}.c2-beacon.example.test`, i % 3600),
      );
      const out = await scoped(() => dnsRun(tail, 5));
      expect(out.groups).toBe(AZURE_DNS_INFO_GROUPS_MAX + AZURE_DNS_RULE_ADMITTED_MAX);
      expect(out.overflowInfo).toBe(2);
      // The two rows no rule was checked against are said so in the import note.
      expect(out.overflowUngraded).toBe(2);
      expect(azureDnsOmissions(out).join(" ")).toContain("2 of them not checked against the tagger rules");
      expect(out.events.every((e) => e.severity === "High")).toBe(true);
    });
  },
);

// ───────────────────────────── Google Workspace summary caps ─────────────────────────────

const T0 = Date.parse("2026-05-02T10:00:00.000Z");
const gwsAt = (s: number) => new Date(T0 + s * 1000).toISOString();
let q = 0;
const gwsRec = (app: string, time: string, actor: Record<string, unknown>, events: unknown[]) => ({
  kind: "admin#reports#activity",
  id: { time, uniqueQualifier: String(--q), applicationName: app, customerId: "C01abc" },
  actor,
  ipAddress: "203.0.113.10",
  events,
});
const ALICE = { email: "alice@example.test", profileId: "100000000000000000001" };

// One authorization each by Alice, of `count` clients; the last one is named after mallory.
const oauthRecords = (count: number) =>
  Array.from({ length: count }, (_, i) => {
    const last = i === count - 1;
    return gwsRec("token", gwsAt(i), ALICE, [
      {
        type: "auth",
        name: "authorize",
        parameters: [
          { name: "client_id", value: `${String(100000000000 + i)}-synthetic-oauth-client` },
          { name: "app_name", value: last ? "mallory sync" : `Backup ${i}` },
          { name: "client_type", value: "WEB" },
          { name: "scope", multiValue: ["https://www.googleapis.com/auth/gmail.readonly"] },
        ],
      },
    ]);
  });

const tp = (name: string, value: string | number) =>
  typeof value === "number" ? { name, intValue: String(value) } : { name, value };
// One requested Takeout job each; the last one was initiated by mallory.
const takeoutRecords = (count: number) =>
  Array.from({ length: count }, (_, i) =>
    gwsRec("takeout", gwsAt(i), { email: "alice@example.test", profileId: "1234" }, [
      {
        type: "USER_TAKEOUT",
        name: "STARTED_USER_TAKEOUT",
        parameters: [
          tp("TAKEOUT_ID", `job-${i}`),
          tp("USER_EMAIL", "alice@example.test"),
          tp("INITIATED_BY", i === count - 1 ? "mallory@example.test" : "alice@example.test"),
          tp("PRODUCTS_REQUESTED", "mail, drive"),
          tp("TAKEOUT_DESTINATION", "EMAIL"),
          tp("START_TIME", 1777716000 + i),
        ],
      },
    ]),
  );

// One user-access grant each, on `count` documents; the last one is shared to mallory.
const driveRecords = (count: number) =>
  Array.from({ length: count }, (_, i) =>
    gwsRec("drive", gwsAt(i), { email: "alice@example.test", profileId: "1000" }, [
      {
        type: "acl_change",
        name: "change_user_access",
        parameters: [
          { name: "doc_id", value: `1AbCdEfGhIjKlMnOpQrStUvWxYz${i}` },
          { name: "doc_title", value: `Plan ${i}` },
          { name: "doc_type", value: "spreadsheet" },
          { name: "owner", value: "alice@example.test" },
          { name: "owner_is_shared_drive", boolValue: false },
          { name: "primary_event", boolValue: true },
          { name: "old_value", value: "none" },
          { name: "new_value", value: "can_edit" },
          {
            name: "target_user",
            value: i === count - 1 ? "mallory@example.test" : "bob@example.test",
          },
        ],
      },
    ]),
  );

const builders: Array<
  [string, (r: Record<string, unknown>[]) => MappedEvent[], Record<string, unknown>[], number]
> = [
  ["OAuth lifecycles", gwsOAuthLifecycles, oauthRecords(GWS_LIFECYCLES_MAX + 2), GWS_LIFECYCLES_MAX],
  ["Takeout jobs", gwsTakeoutLifecycles, takeoutRecords(GWS_TAKEOUT_MAX + 2), GWS_TAKEOUT_MAX],
  ["Drive exposure", gwsDriveExposureRows, driveRecords(GWS_EXPOSURE_MAX + 2), GWS_EXPOSURE_MAX],
];
const mallory = <E extends { description: string }>(rows: E[]) =>
  rows.find((r) => r.description.includes("mallory"));

describe.each(builders)(
  "Google Workspace %s cut ranks by the pre-grade (#3752)",
  (_name, build, records, max) => {
    it("without a scope the rule's finding is cut (the defect)", () => {
      const rows = build(records);
      expect(rows).toHaveLength(max + 1);
      expect(mallory(rows)).toBeUndefined();
    });

    it("inside a scope it is kept, untouched; one more finding is counted as omitted", async () => {
      const plain = build(records);
      const rows = await scoped(() => build(records));
      expect(rows).toHaveLength(max + 1);
      const kept = mallory(rows);
      expect(kept).toBeDefined();
      // The builder's row goes on as built: the aggregator raises it, once.
      expect(kept?.taggerRaisedFrom).toBeUndefined();
      expect(rows.at(-1)?.description).toContain("further");
      expect(rows.at(-1)?.description).toContain(" 2 further");
      expect(rows.at(-1)?.severity).toBe(plain.at(-1)?.severity);
    });

    it("with no rule raising anything the cut is the builder's, row for row", async () => {
      // JSON: the aggregator's own preparation mark (a symbol) is all that may differ, and it would set it.
      const json = (rows: MappedEvent[]) => JSON.parse(JSON.stringify(rows)) as unknown;
      expect(json(await nothingMatches(() => build(records)))).toEqual(json(build(records)));
    });
  },
);

describe("a Google Workspace import raises the summary the cut kept (#3752)", () => {
  it("the aggregator raises it once and marks where it came from", async () => {
    const report = JSON.stringify(takeoutRecords(GWS_TAKEOUT_MAX + 2));
    const out = await scoped(() => parseGoogleWorkspaceReport(report));
    const kept = mallory(out.events);
    expect(kept?.severity).toBe("Critical");
    expect(kept?.taggerRaisedFrom).toBe("Medium");
  });
});
