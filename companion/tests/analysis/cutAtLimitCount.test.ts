import { describe, it, expect, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { createImportDebugRecorder } from "../../src/analysis/importDebug.js";
import { cutAtLimitFromDebug } from "../../src/analysis/importMeta.js";
import { overCapNote } from "../../src/analysis/ingest/overCapNote.js";
import { recordBulkDebug, type BulkRunTotals } from "../../src/analysis/ingest/bulkRunFinish.js";
import { parseSentinelLinux } from "../../src/analysis/sentinelLinuxImport.js";
import { parseSocrates } from "../../src/analysis/socratesImport.js";
import { importActivityEntry, addCounts } from "../../src/analysis/importNotification.js";

// The number behind "rows cut by the row limit": every row that reached neither timeline, counted once,
// whichever importer cut it.

const alert = (minute: number, name: string, severity: number) => ({
  timestamp: new Date(Date.UTC(2026, 2, 1, 8, minute)).toISOString(),
  event_type: "alert",
  src_ip: "192.0.2.10",
  dest_ip: "198.51.100.20",
  dest_port: 443,
  proto: "TCP",
  alert: { signature: name, signature_id: minute + 1, severity, category: "test" },
});

interface ImportOptions {
  label: string;
  idPrefix: string;
  importedAt: string;
  debug: ReturnType<typeof createImportDebugRecorder>;
}

describe("rows cut by the import row limit, counted", () => {
  it("counts what the import note counts, when the parser itself reported nothing", () => {
    const debug = createImportDebugRecorder();
    overCapNote({ groups: 12, kept: 10 }, debug);
    expect(cutAtLimitFromDebug(debug)).toBe(2);
  });

  it("does not count a cut twice when the parser already reported all or part of it", () => {
    const debug = createImportDebugRecorder();
    debug.omitted("over_event_cap", 2);
    overCapNote({ groups: 12, kept: 10 }, debug);
    expect(cutAtLimitFromDebug(debug)).toBe(2);
    overCapNote({ groups: 13, kept: 10 }, debug);
    expect(cutAtLimitFromDebug(debug)).toBe(3);
  });

  it("reports nothing when nothing was cut", () => {
    const debug = createImportDebugRecorder();
    expect(overCapNote({ groups: 10, kept: 10 }, debug)).toBe("");
    expect(cutAtLimitFromDebug(debug)).toBeUndefined();
  });

  it("leaves out rows a batched import still wrote to the super-timeline", () => {
    const totals: BulkRunTotals = {
      rows: 30,
      events: 30,
      forensicKept: 15,
      superAppended: 28,
      superEvicted: undefined,
      batches: 3,
      tagged: 0,
      detections: 0,
      dropped: 17,
      inNeither: 2,
      belowFloor: 0,
      gateDemoted: 0,
    };
    const debug = createImportDebugRecorder();
    recordBulkDebug(debug, { dbg: { flush() {} } } as never, totals, "forensic");
    expect(debug.summary().omitted.over_event_cap).toBe(17);
    expect(cutAtLimitFromDebug(debug)).toBe(2);
  });

  it("reaches the activity line of an import that is announced by a message", () => {
    const counts = { added: 1, highCritical: 0, cutAtLimit: 4 };
    const entry = importActivityEntry({ caseId: "c1", source: "velociraptor: x", ok: true, counts });
    expect(entry.detail.split("4 rows cut by the row limit")).toHaveLength(2); // said once
    expect(addCounts(counts, counts)?.cutAtLimit).toBe(8);
  });
});

describe("SO-CRATES cuts its joined list by the shared rule", () => {
  const sigma = (minute: number) => ({
    timestamp: new Date(Date.UTC(2026, 2, 1, 8, minute)).toISOString(),
    rule_title: "late sigma alert",
    rule_id: "r1",
    level: "high",
  });

  it("keeps the network alert nearest the High one", () => {
    const text = JSON.stringify([alert(0, "early", 2), alert(49, "beside it", 2), sigma(50)]);
    const { events } = parseSocrates(text, { maxEvents: 2 });
    expect(events.map((e) => e.description).join("\n")).toContain("beside it");
    expect(events[0].severity).toBe("High");
  });
});

describe("Sentinel Linux counts what its merged list cut", () => {
  it("one event from each of two hosts, room for one", () => {
    const rowOf = (host: string, serial: number) => ({
      Type: "Syslog",
      TimeGenerated: `2026-03-01T08:00:0${serial}Z`,
      Computer: host,
      Facility: "authpriv",
      SeverityLevel: "info",
      ProcessName: "sshd",
      SyslogMessage: `Failed password for root from 192.0.2.${serial} port 4022 ssh2`,
    });
    const debug = createImportDebugRecorder();
    const r = parseSentinelLinux(JSON.stringify([rowOf("lin-a", 1), rowOf("lin-b", 2)]), {
      maxEvents: 1,
      debug,
    });
    expect(r.events).toHaveLength(1);
    expect(cutAtLimitFromDebug(debug)).toBe(r.groups - 1);
    expect(r.groups).toBeGreaterThan(1);
  });
});

// Through the real import, since that is where each one hands its count over.
describe("the import reports what its parser cut", () => {
  async function cutOf(run: (p: AnalysisPipeline, o: ImportOptions) => Promise<unknown>) {
    const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-cut-count-")));
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const pipeline = new AnalysisPipeline({
      stateStore: new StateStore(cases),
      cloudRecordStore: new CloudRecordStore(cases),
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });
    const debug = createImportDebugRecorder();
    vi.stubEnv("DFIR_MAX_EVENTS", "1");
    try {
      await run(pipeline, { label: "f.json", idPrefix: "t1", importedAt: "2026-03-02T00:00:00Z", debug });
    } finally {
      vi.unstubAllEnvs();
    }
    return cutAtLimitFromDebug(debug);
  }

  it("SO-CRATES, whose network half cuts before the lists are joined", async () => {
    const text = JSON.stringify([alert(0, "one", 1), alert(1, "two", 1), alert(2, "three", 1)]);
    expect(await cutOf((p, o) => p.importSocrates("c1", text, o))).toBe(2);
  });

  it("Defender XDR, whose import adds its own count, is not counted twice", async () => {
    const started = (n: number) => ({
      Timestamp: `2026-03-01T08:00:0${n}Z`,
      DeviceName: "host-a.example.test",
      ActionType: "ProcessCreated",
      FileName: `tool${n}.exe`,
      FolderPath: `C:\\Tools\\tool${n}.exe`,
      ProcessCommandLine: `tool${n}.exe`,
      InitiatingProcessFileName: "explorer.exe",
      ReportId: n,
    });
    const text = [1, 2, 3].map((n) => JSON.stringify(started(n))).join("\n");
    expect(await cutOf((p, o) => p.importMdeHunting("c1", text, o))).toBe(2);
  });

  it("TheHive", async () => {
    const text = JSON.stringify(
      [1, 2, 3].map((n) => ({
        _type: "alert",
        _createdAt: 1706400000000 + n,
        title: `Alert ${n}`,
        severity: 2,
      })),
    );
    expect(await cutOf((p, o) => p.importTheHive("c1", text, o))).toBe(2);
  });

  it("Azure DNS", async () => {
    const lookup = (n: number) => ({
      TimeGenerated: `2026-03-01T08:00:0${n}Z`,
      SourceIpAddress: `10.0.4.${n}`,
      QueryName: `app${n}.example.com.`,
      QueryType: "A",
      QueryClass: "IN",
      ResponseCode: 0,
      Answer: "[]",
      ResolverPolicyRuleAction: "None",
      Type: "DNSQueryLogs",
    });
    const text = [1, 2, 3].map((n) => JSON.stringify(lookup(n))).join("\n");
    expect(await cutOf((p, o) => p.importAzureDns("c1", text, o))).toBe(2);
  });
});
