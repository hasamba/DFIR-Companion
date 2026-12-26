import { describe, it, expect } from "vitest";
import { parseOktaSystemLog, parseOktaSystemLogGated } from "../../src/analysis/oktaImport.js";
import { parseK8sAudit, parseK8sAuditGated } from "../../src/analysis/k8sAuditImport.js";
import { parseAzureStorageLog, parseAzureStorageLogGated } from "../../src/analysis/azureStorageLogImport.js";
import {
  parseGoogleWorkspaceReport,
  parseGoogleWorkspaceReportGated,
} from "../../src/analysis/googleWorkspaceParse.js";
import { parseCrowdstrikeExport, parseCrowdstrikeExportGated } from "../../src/analysis/crowdstrikeImport.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { fakeLedger } from "../helpers/logLedgerFixtures.js";
import {
  csConnect,
  gwsLoginFailure,
  k8sGetSecret,
  ndjson,
  oktaFailure,
  range,
  storageGetBlob,
} from "../helpers/providerLogFixtures.js";

// #3361 part B, inside the parsers: a record the case already holds (by the provider's own id) is not
// folded into any group's count, and without a ledger the gated parse equals the plain one.

const counted = (events: readonly SiemEvent[]) => events.reduce((n, e) => n + (e.count ?? 1), 0);
const keysOf = (seen: ReadonlyArray<{ key: string }>) => seen.map((s) => s.key);

describe("without a ledger the gated parse is the plain parse (#3361)", () => {
  it("Okta", async () => {
    const text = ndjson([...range(0, 4, oktaFailure), { hello: "world" }]);
    expect(await parseOktaSystemLogGated(text)).toEqual(parseOktaSystemLog(text));
  });
  it("Kubernetes audit", async () => {
    const text = ndjson([...range(0, 4, k8sGetSecret), { kind: "Event" }]);
    expect(await parseK8sAuditGated(text)).toEqual(parseK8sAudit(text));
  });
  it("Azure Storage", async () => {
    const text = ndjson(range(0, 4, storageGetBlob));
    expect(await parseAzureStorageLogGated(text)).toEqual(parseAzureStorageLog(text));
  });
  it("Google Workspace", async () => {
    const text = JSON.stringify({ items: range(0, 4, gwsLoginFailure) });
    expect(await parseGoogleWorkspaceReportGated(text)).toEqual(parseGoogleWorkspaceReport(text));
  });
  it("CrowdStrike", async () => {
    const text = ndjson(range(0, 4, csConnect));
    expect(await parseCrowdstrikeExportGated(text)).toEqual(parseCrowdstrikeExport(text));
  });
});

describe("the provider's own id is the identity (#3361)", () => {
  it("Okta: uuid", async () => {
    const a = fakeLedger();
    await parseOktaSystemLogGated(ndjson([oktaFailure(1)]), { recordLedger: a.ledger });
    expect(keysOf(a.seen)).toEqual(["log:okta|00000000-0000-4000-8000-000000000001"]);
    expect(a.seen[0].hashIdentified).toBe(false);
  });

  it("Google Workspace: tenant + application + time + uniqueQualifier", async () => {
    const a = fakeLedger();
    await parseGoogleWorkspaceReportGated(JSON.stringify({ items: [gwsLoginFailure(1)] }), {
      recordLedger: a.ledger,
    });
    expect(keysOf(a.seen)).toEqual(["log:google-workspace|C0test|login|2026-03-01T11:01:00.000Z|1001"]);
  });

  it("Kubernetes audit: auditID + stage", async () => {
    const a = fakeLedger();
    const rec = k8sGetSecret(1);
    await parseK8sAuditGated(ndjson([{ ...rec, stage: "RequestReceived" }, rec]), { recordLedger: a.ledger });
    expect(keysOf(a.seen)).toEqual([
      "log:k8s-audit|00000000-0000-4000-9000-000000000001|RequestReceived",
      "log:k8s-audit|00000000-0000-4000-9000-000000000001|ResponseComplete",
    ]);
  });

  it("Azure Storage: request id with resource, operation and time", async () => {
    const a = fakeLedger();
    await parseAzureStorageLogGated(ndjson([storageGetBlob(1)]), { recordLedger: a.ledger });
    expect(a.seen[0].key).toMatch(
      /^log:azure-storage\|\/subscriptions\/.*\/storageaccounts\/acctest\/blobservices\/default\|00000000-0000-4000-a000-000000000001\|GetBlob\|2026-03-01T11:01:00.000Z$/,
    );
  });

  it("CrowdStrike: aid + event id", async () => {
    const a = fakeLedger();
    await parseCrowdstrikeExportGated(ndjson([csConnect(1)]), { recordLedger: a.ledger });
    expect(keysOf(a.seen)).toEqual([
      "log:crowdstrike|0123456789abcdef0123456789abcdef|00000000-0000-4000-b000-000000000001",
    ]);
  });
});

describe("a record already in the case is not counted again (#3361)", () => {
  it("Okta: only B's new records fold into the group, stamped with a log- group", async () => {
    const a = fakeLedger();
    await parseOktaSystemLogGated(ndjson(range(0, 20, oktaFailure)), { recordLedger: a.ledger });
    const b = fakeLedger(a.keys());
    const r = await parseOktaSystemLogGated(ndjson(range(10, 30, oktaFailure)), { recordLedger: b.ledger });
    expect(counted(r.events)).toBe(10);
    expect(r.dropped).toBe(0); // a skipped duplicate is not "dropped"
    expect(r.events[0].sourceRecords?.group).toMatch(/^log-t:/);
  });

  it("Google Workspace: every event row of a kept record stays, a duplicate record adds none", async () => {
    const twoEvents = gwsLoginFailure(5, {
      events: [
        { type: "login", name: "login_failure", parameters: [] },
        { type: "login", name: "login_challenge", parameters: [] },
      ],
    });
    const a = fakeLedger(new Set(["log:google-workspace|C0test|login|2026-03-01T11:00:00.000Z|1000"]));
    const r = await parseGoogleWorkspaceReportGated(
      JSON.stringify({ items: [gwsLoginFailure(0), twoEvents] }),
      {
        recordLedger: a.ledger,
      },
    );
    expect(counted(r.events)).toBe(2);
    expect(r.events.map((e) => e.description).join("\n")).toContain("login_challenge");
  });

  it("CrowdStrike: the same event in a CSV export and a JSON export is a duplicate, not a conflict", async () => {
    const rec = csConnect(2, { "@timestamp": "2026-03-01T11:02:05.000Z", "#repo": "base_sensor" });
    const a = fakeLedger();
    await parseCrowdstrikeExportGated(ndjson([rec]), { recordLedger: a.ledger });
    const plain = csConnect(2);
    const cols = Object.keys(plain);
    const csv = [cols.join(","), cols.map((c) => String(plain[c])).join(",")].join("\n");
    const b = fakeLedger();
    await parseCrowdstrikeExportGated(csv, { recordLedger: b.ledger });
    expect(b.seen[0]).toEqual(a.seen[0]);
  });
});

describe("a Kubernetes record that conflicts with an earlier import (#4149)", () => {
  it("stays its own row when rows are keyed by caller, below and above the caller limit", async () => {
    const conflicting = "00000000-0000-4000-9000-000000000001";
    const from = (ip: string) => (i: number) => k8sGetSecret(i, { sourceIPs: [ip] });
    const parse = (recs: object[]) =>
      parseK8sAuditGated(ndjson(recs as never), {
        recordLedger: fakeLedger(new Set(), (id) => (id.key.includes(conflicting) ? "conflict" : "new"))
          .ledger,
      });
    const few = await parse(range(0, 4, from("192.0.2.10")));
    expect(few.events.map((e) => e.count ?? 1)).toEqual([3, 1]);
    expect(few.events[1].sourceRecords?.conflict).toBe(true);
    const many = await parse(range(0, 12, (i) => from(`192.0.2.${i + 1}`)(i)));
    expect(many.events.map((e) => e.count ?? 1)).toEqual([11, 1]);
    expect(many.events[0].description).toContain("from 11 different addresses");
    expect(many.events[1].description).toContain("from 192.0.2.2 [record id conflict");
  });
});

describe("a record with no provider id falls back to its canonical line (#3361)", () => {
  it("two identical id-less records in one file stay two records", async () => {
    const twin = oktaFailure(3, { uuid: undefined });
    const a = fakeLedger();
    await parseOktaSystemLogGated(ndjson([twin, twin]), { recordLedger: a.ledger });
    expect(a.seen.map((id) => id.key.replace(/sha256:[0-9a-f]+/, "h"))).toEqual([
      "log:okta|h|#1",
      "log:okta|h|#2",
    ]);
    expect(a.seen[0].hashIdentified).toBe(true);
    const b = fakeLedger(a.keys());
    const r = await parseOktaSystemLogGated(ndjson([twin, twin, twin]), { recordLedger: b.ledger });
    expect(counted(r.events)).toBe(1);
  });
});
