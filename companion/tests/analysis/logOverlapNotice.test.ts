import { describe, it, expect } from "vitest";
import {
  fromImporter,
  importWindows,
  legacyOverlap,
  mergeIntervals,
  overlapClause,
} from "../../src/analysis/ingest/logOverlapNotice.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3294 §3: the wording and matching rules of the old-import overlap notice.

const at = (hhmm: string, day = "01") => Date.parse(`2026-03-${day}T${hhmm}:00.000Z`);
const ev = (over: Partial<ForensicEvent>): ForensicEvent => ({
  id: "x",
  timestamp: "2026-03-01T11:00:00.000Z",
  description: "d",
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  sources: ["FortiGate"],
  asset: "FGT-EDGE-01",
  ...over,
});

describe("overlapClause", () => {
  it("lists merged windows sorted by start, as YYYY-MM-DD HH:MM–HH:MM UTC", () => {
    expect(
      overlapClause([
        { start: at("12:30"), end: at("12:40") },
        { start: at("11:00"), end: at("11:30") },
        { start: at("11:30"), end: at("11:50") }, // touches the one before: merged
      ]),
    ).toBe(
      "overlaps an import made before duplicate tracking (2026-03-01 11:00–11:50 UTC, 2026-03-01 12:30–12:40 UTC); counts in that window may be doubled",
    );
  });

  it("lists at most three windows, then says how many more", () => {
    const windows = ["09", "10", "11", "12", "13"].map((h) => ({ start: at(`${h}:00`), end: at(`${h}:10`) }));
    expect(overlapClause(windows)).toContain("2026-03-01 11:00–11:10 UTC and 2 more)");
  });

  it("gives the end its own date when the window crosses midnight", () => {
    expect(overlapClause([{ start: at("23:50"), end: at("00:10", "02") }])).toContain(
      "(2026-03-01 23:50–2026-03-02 00:10 UTC)",
    );
  });

  it("is empty with no overlap", () => {
    expect(overlapClause([])).toBe("");
    expect(mergeIntervals([])).toEqual([]);
  });
});

describe("legacyOverlap", () => {
  const windows = importWindows("fortigate", [
    ev({ timestamp: "2026-03-01T11:00:00.000Z", endTimestamp: "2026-03-01T12:50:00.000Z" }),
  ]);

  it("is the intersection with the same device's window, device compared case-insensitively", () => {
    const legacy = ev({
      asset: "fgt-edge-01",
      timestamp: "2026-03-01T10:00:00.000Z",
      endTimestamp: "2026-03-01T11:50:00.000Z",
    });
    expect(legacyOverlap("fortigate", windows, legacy)).toEqual({ start: at("11:00"), end: at("11:50") });
  });

  it("ignores a row with log-ledger provenance, another device, another importer or no overlap", () => {
    const span = { timestamp: "2026-03-01T10:00:00.000Z", endTimestamp: "2026-03-01T11:50:00.000Z" };
    const ledgered = ev({
      ...span,
      sourceRecords: { group: "log-3:000000000000000000000000", count: 1, refs: [] },
    });
    expect(legacyOverlap("fortigate", windows, ledgered)).toBeNull();
    expect(legacyOverlap("fortigate", windows, ev({ ...span, asset: "FGT-OTHER" }))).toBeNull();
    expect(legacyOverlap("fortigate", windows, ev({ ...span, sources: ["PAN-OS"] }))).toBeNull();
    expect(legacyOverlap("fortigate", windows, ev({ timestamp: "2026-03-01T09:00:00.000Z" }))).toBeNull();
    // A cloud group is not log-ledger provenance: such a row is still legacy for these importers.
    const cloud = ev({
      ...span,
      sourceRecords: { group: "m1:000000000000000000000000", count: 1, refs: [] },
    });
    expect(legacyOverlap("fortigate", windows, cloud)).not.toBeNull();
  });
});

describe("fromImporter", () => {
  it("Zeek matches conn flow rows only, not the other Zeek rows", () => {
    const flow = {
      sources: ["Zeek"],
      canonical: { evidence: { rawRecords: [{ source: "zeek-conn", locator: "flow:x" }] } },
    };
    const dns = {
      sources: ["Zeek"],
      canonical: { evidence: { rawRecords: [{ source: "zeek-dns", locator: "record:1" }] } },
    };
    expect(fromImporter("zeek-conn", flow as unknown as ForensicEvent)).toBe(true);
    expect(fromImporter("zeek-conn", dns as unknown as ForensicEvent)).toBe(false);
    expect(fromImporter("syslog", { sources: ["Syslog"] })).toBe(true);
    expect(fromImporter("asa", { sources: ["Cisco ASA"] })).toBe(true);
  });
});
