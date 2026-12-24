import { describe, it, expect } from "vitest";
import { parseThorReport } from "../../src/analysis/thorImport.js";
import { mergeDelta } from "../../src/analysis/stateMerge.js";
import { emptyState, type ForensicEvent, type IOC } from "../../src/analysis/stateTypes.js";
import { detectTimelineGaps } from "../../src/analysis/gapDetect.js";
import { buildGeoMap } from "../../src/analysis/geoMap.js";
import { buildDataLeaving } from "../../src/analysis/dataLeaving.js";
import { isByteRow, projectByteRow } from "../../src/analysis/dataLeavingRows.js";
import { GRAPH_BULK_MIN, graphBulkReadSummaries } from "../../src/analysis/graphBulkRead.js";
import { G, USER, mgal } from "../helpers/graphActivityFixtures.js";

// #4116: a repeated THOR finding took its first and last time from the time TEXT. THOR writes UTC times,
// times with a local offset, and fractions without their last zeros, so the first time could be lost.

const WHOLE = "2026-03-01T08:00:00Z";
const FOUR = "2026-03-01T08:00:00.4Z";
const NINE = "2026-03-01T08:00:00.9Z";
const LOCAL_EIGHT = "2026-03-01T10:00:00+02:00"; // 08:00 UTC
const UTC_NINE = "2026-03-01T09:00:00Z";
const SCAN = "2026-03-05T00:00:00Z";

const orders = <T>(xs: readonly T[]): T[][] =>
  xs.length < 2
    ? [[...xs]]
    : xs.flatMap((x, i) => orders([...xs.slice(0, i), ...xs.slice(i + 1)]).map((o) => [x, ...o]));

const FINDING = {
  hostname: "ws01.example.test",
  level: "Alert",
  module: "Filescan",
  message: "Suspicious file",
  file: "C:\\Temp\\a.exe",
};
const artifact = (created: string) => ({ ...FINDING, time: SCAN, created });
const scanned = (time: string) => ({ ...FINDING, time });
const only = (rows: object[]) => {
  const { events } = parseThorReport(rows.map((r) => JSON.stringify(r)).join("\n"));
  expect(events).toHaveLength(1);
  return events[0];
};
const span = (rows: object[]) => {
  const e = only(rows);
  return [e.timestamp, e.endTimestamp];
};

describe("the span of a repeated THOR finding (#4116)", () => {
  it("orders a local-offset time and a UTC time by the moment", () => {
    for (const times of orders([LOCAL_EIGHT, UTC_NINE]))
      expect(span(times.map(artifact))).toEqual([LOCAL_EIGHT, UTC_NINE]);
  });

  it("orders fractions by the moment, for every order of the lines", () => {
    for (const times of orders([WHOLE, FOUR, NINE])) expect(span(times.map(artifact))).toEqual([WHOLE, NINE]);
  });

  it("orders times inside one millisecond", () => {
    const [a, b] = ["2026-03-01T08:00:00.1234Z", "2026-03-01T08:00:00.1234567Z"];
    for (const times of orders([a, b])) expect(span(times.map(artifact))).toEqual([a, b]);
  });

  it("keeps the newest time as the end when the newest line comes first", () => {
    expect(span([UTC_NINE, WHOLE].map(artifact))).toEqual([WHOLE, UTC_NINE]);
  });

  it("dates the finding from its one dated line, with no end", () => {
    for (const rows of orders([FINDING, artifact(WHOLE)])) expect(span(rows)).toEqual([WHOLE, undefined]);
    for (const rows of orders([FINDING, scanned(WHOLE)])) expect(only(rows).timeBasis).toBe("scan");
  });

  it("never lets text that is not a time win over a time", () => {
    for (const rows of orders(["n/a", FOUR, WHOLE].map(artifact))) expect(span(rows)).toEqual([WHOLE, FOUR]);
  });

  it("does not claim scan time for a moment an artifact recorded, in any spelling or order", () => {
    const rows = [scanned("2026-03-01T08:00:00.000Z"), artifact(LOCAL_EIGHT), scanned(WHOLE)];
    for (const order of orders(rows)) expect(only(order).timeBasis).toBeUndefined();
  });

  it("takes the scan mark from the line that gives the first moment", () => {
    for (const rows of orders([scanned(LOCAL_EIGHT), artifact(UTC_NINE)]))
      expect(only(rows).timeBasis).toBe("scan");
    for (const rows of orders([artifact(LOCAL_EIGHT), scanned(UTC_NINE)]))
      expect(only(rows).timeBasis).toBeUndefined();
  });

  it("does not let the scan time extend a finding an artifact dates", () => {
    const evening = "2026-03-01T20:00:00Z";
    for (const rows of orders([artifact(WHOLE), artifact(UTC_NINE), scanned(evening)]))
      expect(span(rows)).toEqual([WHOLE, UTC_NINE]);
    for (const rows of orders([artifact("n/a"), scanned(WHOLE), scanned(evening)]))
      expect(span(rows)).toEqual([WHOLE, evening]);
  });

  it("does not hide a silence in the record behind the scan time", () => {
    const at = (h: string) => `2026-03-01T${h}:00:00Z`;
    const other = (id: string, timestamp: string): ForensicEvent => ({
      id,
      timestamp,
      description: `logon ${id}`,
      severity: "Medium",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
    });
    for (const rows of orders([artifact(at("08")), scanned(at("20"))])) {
      const finding = { ...only(rows), id: "t1", relatedFindingIds: [], sourceScreenshots: [] };
      const [gap] = detectTimelineGaps([other("a", at("07")), finding, other("b", at("21"))], {
        minGapMinutes: 120,
        densityFactor: 0,
      });
      expect([gap?.startTimestamp, gap?.endTimestamp]).toEqual([at("08"), at("21")]);
    }
  });

  it("is saved in UTC with the right first and last time", () => {
    const event = { ...only([UTC_NINE, LOCAL_EIGHT].map(artifact)), id: "t1", relatedFindingIds: [] };
    const delta = {
      findings: [],
      iocs: [],
      mitreTechniques: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
      summary: "",
      forensicEvents: [event],
    };
    const ctx = { windowSequence: 1, timestamp: SCAN, sourceScreenshots: [] };
    const [saved] = mergeDelta(emptyState("c1"), delta, ctx).forensicTimeline;
    expect(Date.parse(saved.timestamp)).toBe(Date.parse(WHOLE));
    expect(saved.timestamp.endsWith("Z")).toBe(true);
    expect(saved.endTimestamp).toBe(UTC_NINE);
  });
});

describe("first and last time in the summaries (#4116)", () => {
  const event = (id: string, timestamp: string): ForensicEvent => ({
    id,
    timestamp,
    description: `flow ${id}`,
    severity: "Low",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    srcIp: "10.0.0.1",
    dstIp: "198.51.100.7",
    port: 443,
    sources: ["Zeek"],
    transfer: { kind: "flow", sent: 100 },
  });

  it("a Graph bulk read runs from its first to its last request", () => {
    for (const times of orders([WHOLE, FOUR, NINE])) {
      const rows = Array.from({ length: GRAPH_BULK_MIN }, (_, i) => ({
        ...mgal({ n: i + 1, uri: `${G}/users/${USER}/messages/AAMkADsynthetic${1000 + i}x1` }),
        TimeGenerated: times[i % 3],
      }));
      const [s] = graphBulkReadSummaries(rows);
      expect([s.timestamp, s.endTimestamp]).toEqual([WHOLE, NINE]);
    }
  });

  it("the data-leaving rows and totals do too", () => {
    for (const times of orders([WHOLE, FOUR, NINE])) {
      const rows = times.flatMap((t, i) => {
        const row = projectByteRow(event(`e${i}`, t), false);
        return row && isByteRow(row) ? [row] : [];
      });
      const s = buildDataLeaving({ rows, legacy: [], hosts: [], forensic: [] });
      expect([s.rows[0].first, s.rows[0].last]).toEqual([WHOLE, NINE]);
      expect([s.destinations[0].first, s.destinations[0].last]).toEqual([WHOLE, NINE]);
    }
  });

  it("the map's first and last seen do too", () => {
    const geo = { source: "GeoIP", verdict: "unknown" as const, fetchedAt: WHOLE, lat: 1, lon: 1 };
    const ioc: IOC = {
      id: "i1",
      type: "ip",
      value: "198.51.100.7",
      firstSeen: WHOLE,
      enrichments: [geo],
    };
    for (const times of orders([WHOLE, FOUR, NINE])) {
      const forensicTimeline = times.map((t, i) => event(`e${i}`, t));
      const [m] = buildGeoMap({ ...emptyState("c1"), iocs: [ioc], forensicTimeline }).markers;
      expect([m.firstSeen, m.lastSeen]).toEqual([WHOLE, NINE]);
    }
  });
});
