import { describe, it, expect } from "vitest";
import { compareTimes, earliestTime, latestTime } from "../../src/analysis/timeOrder.js";
import { aggregateEvents, type MappedEvent } from "../../src/analysis/siemImport.js";
import { correlateEvents } from "../../src/analysis/correlate.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #4113: times were compared as text, where "08:00:00.400Z" comes before "08:00:00Z". An event joined
// from two tools, or counted from one file with mixed precision, could end before it started.

const WHOLE = "2026-03-01T08:00:00Z";
const FOUR = "2026-03-01T08:00:00.400Z";
const NINE = "2026-03-01T08:00:00.900Z";

const orders = <T>(xs: readonly T[]): T[][] =>
  xs.length < 2
    ? [[...xs]]
    : xs.flatMap((x, i) => orders([...xs.slice(0, i), ...xs.slice(i + 1)]).map((o) => [x, ...o]));

describe("time order", () => {
  it("orders times by the moment, whatever their precision", () => {
    expect(compareTimes(WHOLE, FOUR)).toBeLessThan(0);
    expect(compareTimes("2026-03-01T08:00:00.12Z", "2026-03-01T08:00:00.1234567Z")).toBeLessThan(0);
    expect(compareTimes("2026-03-01T08:00:00.1234Z", "2026-03-01T08:00:00.1234001Z")).toBeLessThan(0);
    expect(compareTimes(WHOLE, "2026-03-01T08:00:00.000Z")).toBe(0);
  });

  it("reads a time without a zone as UTC and a time with an offset as its moment", () => {
    expect(compareTimes("2026-03-01T08:00:00", WHOLE)).toBe(0);
    expect(compareTimes("2026-03-01 09:00:00Z", WHOLE)).toBeGreaterThan(0);
    expect(compareTimes("2026-03-01T10:00:00+02:00", WHOLE)).toBe(0);
  });

  it("never lets text that is not a time win over a time, in any order", () => {
    for (const list of orders(["", "not a time", FOUR, WHOLE, "n/a"])) {
      expect(earliestTime(list)).toBe(WHOLE);
      expect(latestTime(list)).toBe(FOUR);
    }
    expect(earliestTime(["b", "a"])).toBe("a");
    expect(latestTime(["", undefined])).toBeUndefined();
  });

  it("picks the same spelling of one moment in any order", () => {
    for (const list of orders([WHOLE, "2026-03-01T08:00:00.000Z"])) {
      expect(earliestTime(list)).toBe("2026-03-01T08:00:00.000Z");
      expect(latestTime(list)).toBe("2026-03-01T08:00:00.000Z");
    }
  });
});

describe("the span of a counted event (#4113)", () => {
  const row = (timestamp: string): MappedEvent => ({
    timestamp,
    description: "sign-in",
    severity: "Low",
    mitre: [],
    aggKey: "k",
    sources: ["Tool"],
  });

  it("runs from the first to the last moment for every order of the rows", () => {
    for (const times of orders([WHOLE, FOUR, NINE])) {
      const [event] = aggregateEvents(times.map(row)).events;
      expect([event.timestamp, event.endTimestamp, event.count]).toEqual([WHOLE, NINE, 3]);
    }
  });

  it("never takes an impossible time that is written like a real one", () => {
    const impossible = ["2026-03-01T08:00:99.500Z", "2026-13-01T08:00:00.500Z", "2026-03-01T25:00:00.500Z"];
    for (const bad of impossible)
      for (const times of orders([WHOLE, FOUR, bad])) {
        const [event] = aggregateEvents(times.map(row)).events;
        expect([event.timestamp, event.endTimestamp]).toEqual([WHOLE, FOUR]);
      }
  });

  it("takes the time of a dated row when the first row has none", () => {
    const [event] = aggregateEvents(["", FOUR, WHOLE].map(row)).events;
    expect([event.timestamp, event.endTimestamp]).toEqual([WHOLE, FOUR]);
  });
});

describe("the span of a joined event (#4113)", () => {
  const IMAGE = "C:\\Windows\\System32\\whoami.exe";
  const reading = (id: string, timestamp: string, over: Partial<ForensicEvent> = {}): ForensicEvent => ({
    id,
    timestamp,
    description: `process start read by ${id}`,
    severity: "Low",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: "ws01.example.test",
    path: IMAGE,
    commandLine: "whoami /all",
    sources: [`Tool ${id}`],
    ...over,
  });
  const span = (events: ForensicEvent[]): Array<string | undefined> => {
    const rows = correlateEvents(events);
    expect(rows).toHaveLength(1);
    return [rows[0].timestamp, rows[0].endTimestamp];
  };

  it("starts at the whole second and ends at the fraction, in both orders", () => {
    expect(span([reading("a", WHOLE), reading("b", FOUR)])).toEqual([WHOLE, FOUR]);
    expect(span([reading("b", FOUR), reading("a", WHOLE)])).toEqual([WHOLE, FOUR]);
  });

  it("has no end when both tools name the same moment", () => {
    expect(span([reading("a", WHOLE), reading("b", "2026-03-01T08:00:00.000Z")])[1]).toBeUndefined();
  });

  it("puts a stored reversed event right when its rows are imported again", () => {
    const stored = reading("a", FOUR, { endTimestamp: WHOLE, sources: ["Tool a", "Tool b"] });
    expect(span([stored, reading("a2", WHOLE, { sources: ["Tool a"] })])).toEqual([WHOLE, FOUR]);
  });

  it("does not keep an end that is before the start", () => {
    const stored = reading("a", FOUR, { endTimestamp: WHOLE });
    const [start, end] = span([stored, reading("b", FOUR)]);
    expect(end === undefined || compareTimes(end, start!) > 0).toBe(true);
  });

  it("drops the scan-time mark when an artifact gives the same moment", () => {
    const scan = reading("s", "2026-03-01T08:00:00.000Z", { timeBasis: "scan" });
    const [row] = correlateEvents([scan, reading("a", WHOLE)]);
    expect(row.timeBasis).toBeUndefined();
  });
});
