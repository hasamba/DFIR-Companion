import { describe, it, expect } from "vitest";
import {
  findBusyPeriod,
  inBusyPeriod,
  busyMediumCap,
  splitByBusyPeriod,
} from "../../src/analysis/synthBusyPeriod.js";
import type { ForensicEvent, Severity } from "../../src/analysis/stateTypes.js";

// #3708: the densest run of suspicious (Critical/High/Medium) rows, by the hour.

const BASE = Date.parse("2026-03-08T00:00:00Z");
const HOUR = 3_600_000;
const at = (ms: number): string => new Date(BASE + ms).toISOString();

function ev(id: string, ms: number, severity: Severity = "High"): ForensicEvent {
  return {
    id,
    timestamp: at(ms),
    description: `row ${id}`,
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

/** A quiet two-day build (one High row every 2 hours) then a 5-hour burst (40 rows an hour). */
function buildThenBurst(): ForensicEvent[] {
  const out: ForensicEvent[] = [];
  for (let h = 0; h < 48; h += 2) out.push(ev(`b${h}`, h * HOUR));
  for (let h = 0; h < 5; h++)
    for (let i = 0; i < 40; i++)
      out.push(ev(`a${h}-${i}`, (50 + h) * HOUR + i * 60_000, i % 10 === 0 ? "Medium" : "High"));
  return out;
}

describe("findBusyPeriod (#3708)", () => {
  it("finds the attack burst after a quiet build period", () => {
    const p = findBusyPeriod(buildThenBurst());
    expect(p).not.toBeNull();
    expect(p!.start).toBe(at(50 * HOUR));
    expect(p!.end).toBe(at(55 * HOUR));
  });

  it("returns null when suspicious rows are spread evenly", () => {
    const even = Array.from({ length: 200 }, (_, i) => ev(`e${i}`, i * HOUR));
    expect(findBusyPeriod(even)).toBeNull();
  });

  it("returns null when every suspicious row is inside the busy hours", () => {
    const only = Array.from({ length: 100 }, (_, i) => ev(`e${i}`, i * 60_000));
    expect(findBusyPeriod(only)).toBeNull();
  });

  it("returns null with too few suspicious rows to call a burst", () => {
    const few = [ev("x", 0), ...Array.from({ length: 5 }, (_, i) => ev(`e${i}`, 40 * HOUR + i))];
    expect(findBusyPeriod(few)).toBeNull();
  });

  it("ignores Low, Info and undated rows when measuring density", () => {
    const rows = buildThenBurst();
    const noise = Array.from({ length: 500 }, (_, i) => ev(`n${i}`, 10 * HOUR + i, "Low"));
    const undated = { ...ev("u", 0), timestamp: "" };
    expect(findBusyPeriod([...rows, ...noise, undated])!.start).toBe(at(50 * HOUR));
  });

  it("is deterministic regardless of input order", () => {
    const rows = buildThenBurst();
    expect(findBusyPeriod([...rows].reverse())).toEqual(findBusyPeriod(rows));
  });
});

describe("busy-period helpers (#3708)", () => {
  it("inBusyPeriod is inclusive of the start and exclusive of the end", () => {
    const p = findBusyPeriod(buildThenBurst())!;
    expect(inBusyPeriod(ev("s", 50 * HOUR), p)).toBe(true);
    expect(inBusyPeriod(ev("e", 55 * HOUR), p)).toBe(false);
    expect(inBusyPeriod({ ...ev("u", 0), timestamp: "" }, p)).toBe(false);
  });

  it("busyMediumCap is a tenth of the cap", () => {
    expect(busyMediumCap(600)).toBe(60);
    expect(busyMediumCap(9)).toBe(0);
  });

  it("splitByBusyPeriod counts dated rows inside and outside", () => {
    const p = findBusyPeriod(buildThenBurst())!;
    const rows = [ev("in", 51 * HOUR), ev("out", 2 * HOUR), { ...ev("u", 0), timestamp: "" }];
    expect(splitByBusyPeriod(rows, p)).toEqual({ inside: 1, outside: 1 });
  });
});
