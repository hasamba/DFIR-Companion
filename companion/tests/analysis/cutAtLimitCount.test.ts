import { describe, it, expect } from "vitest";
import { createImportDebugRecorder } from "../../src/analysis/importDebug.js";
import { cutAtLimitFromDebug } from "../../src/analysis/importMeta.js";
import { overCapNote } from "../../src/analysis/ingest/overCapNote.js";
import { recordBulkDebug, type BulkRunTotals } from "../../src/analysis/ingest/bulkRunFinish.js";
import { parseSentinelLinux } from "../../src/analysis/sentinelLinuxImport.js";
import { parseSocrates } from "../../src/analysis/socratesImport.js";
import { importActivityEntry, addCounts } from "../../src/analysis/importNotification.js";

// The number behind "rows cut by the row limit": every row that reached neither timeline, counted once,
// whichever importer cut it.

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
    expect(entry.detail).toContain("4 rows cut by the row limit");
    expect(addCounts(counts, counts)?.cutAtLimit).toBe(8);
  });
});

describe("SO-CRATES cuts its joined list by the shared rule", () => {
  const alert = (minute: number, name: string, severity: number) => ({
    timestamp: new Date(Date.UTC(2026, 2, 1, 8, minute)).toISOString(),
    event_type: "alert",
    src_ip: "192.0.2.10",
    dest_ip: "198.51.100.20",
    dest_port: 443,
    proto: "TCP",
    alert: { signature: name, signature_id: minute + 1, severity, category: "test" },
  });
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

  it("counts the alerts its network half cut", () => {
    const text = JSON.stringify([alert(0, "one", 1), alert(1, "two", 1), alert(2, "three", 1)]);
    const r = parseSocrates(text, { maxEvents: 1 });
    expect(r.events).toHaveLength(1);
    expect(r.groups - r.kept).toBe(2); // what overCapNote reads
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
