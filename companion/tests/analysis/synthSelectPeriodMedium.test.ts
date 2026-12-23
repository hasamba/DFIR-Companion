import { describe, it, expect } from "vitest";
import { createHash } from "node:crypto";
import { selectSynthesisEventsAnnotated, type SelectionClass } from "../../src/analysis/synthSelect.js";
import { seatPeriodMedium } from "../../src/analysis/synthPeriodMedium.js";
import { findBusyPeriod, findPriorityWindow, inBusyPeriod } from "../../src/analysis/synthBusyPeriod.js";
import { BUDGET_CLOUD_OPERATION, operationKeys } from "../../src/analysis/synthSelectOperation.js";
import type { ForensicEvent, Severity } from "../../src/analysis/stateTypes.js";

// #4041: a Medium row in the busiest period must not lose its seat to a Low row from outside it.

const BASE = Date.parse("2026-03-10T00:00:00Z");
const HOUR = 3_600_000;

function ev(id: string, ms: number, severity: Severity, extra: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp: new Date(BASE + ms).toISOString(),
    description: `row ${id}`,
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: "vm-app",
    ...extra,
  };
}

function rows(n: number, prefix: string, from: number, step: number, severity: Severity, asset: string) {
  return Array.from({ length: n }, (_, i) => ev(`${prefix}-${i}`, from + i * step, severity, { asset }));
}

/** Build three days earlier (some High, many Low), then a three-hour burst of High and Medium. */
function buildAndAttack(highs: number, mediums: number, buildHighs = 20): ForensicEvent[] {
  return [
    ...rows(buildHighs, "bh", -72 * HOUR, 600_000, "High", "vm-build"),
    ...rows(150, "bl", -72 * HOUR + 1_000, 60_000, "Low", "vm-build"),
    ...rows(highs, "ah", 0, 20_000, "High", "vm-app"),
    ...rows(mediums, "am", 500, 50_000, "Medium", "vm-lnx"),
  ];
}

function select(events: ForensicEvent[], max: number) {
  return selectSynthesisEventsAnnotated(events, max, () => 1, [], {
    busyPeriod: findBusyPeriod(events),
    priorityWindow: { window: findPriorityWindow(events)! },
  });
}

const count = (sel: ReturnType<typeof select>, prefix: string): number =>
  sel.events.filter((e) => e.id.startsWith(`${prefix}-`)).length;

describe("Medium rows of the busiest period outrank out-of-period Low rows (#4041)", () => {
  it("seats every in-period Medium before any out-of-period Low", () => {
    const sel = select(buildAndAttack(408, 150), 600);
    expect(sel.events).toHaveLength(600);
    expect(count(sel, "am")).toBe(150);
    expect(count(sel, "bl")).toBe(600 - 428 - 150);
    expect(sel.counts.burst).toBeGreaterThan(0);
    expect(Object.values(sel.counts).reduce((a, b) => a + b, 0)).toBe(600);
  });

  // The 15 earliest rows above Info here are 2 build High rows and 13 build Low rows (#4052).
  const EARLY_LOWS = 13;

  it("takes every generic out-of-period Low seat but the earliest when the Mediums do not all fit", () => {
    const sel = select(buildAndAttack(408, 300), 600);
    expect(count(sel, "bl")).toBe(EARLY_LOWS);
    expect(count(sel, "am")).toBe(600 - 428 - EARLY_LOWS);
  });

  it("finds the window when every High and Medium row is in one burst", () => {
    const events = buildAndAttack(450, 50, 0);
    expect(findBusyPeriod(events)).toBeNull();
    expect(findPriorityWindow(events)).not.toBeNull();
    const sel = select(events, 600);
    expect(count(sel, "am")).toBe(50);
  });

  it("does the same on the anchor-overflow path", () => {
    const events = buildAndAttack(700, 150);
    const sel = select(events, 600);
    const p = findBusyPeriod(events)!;
    expect(sel.events.filter((e) => e.severity === "Low" && !inBusyPeriod(e, p))).toHaveLength(EARLY_LOWS);
    expect(sel.events).toHaveLength(600);
  });

  const RUN = "Microsoft.Compute/virtualMachines/runCommand/action";
  const cloud = (id: string, ms: number, severity: Severity): ForensicEvent =>
    ev(id, ms, severity, {
      asset: "vm-build",
      canonical: {
        schemaVersion: 1,
        event: { category: "cloud", type: "activity-operation", action: RUN },
        evidence: { rawRecords: [{ source: "azure-activity", locator: "record:1" }] },
        producer: { importer: "azure-activity", parserVersion: "1", mappingVersion: "test" },
      } as unknown as ForensicEvent["canonical"],
    });

  it("keeps the only row of a cloud operation, however many Mediums wait", () => {
    const sel = select([...buildAndAttack(408, 300), cloud("op-1", -71 * HOUR, "Low")], 600);
    expect(sel.classOf.has("op-1")).toBe(true);
  });

  // Build rows that each show their own operation must not all be kept as "the last of its kind".
  const manyOperations = (distinct: number): ForensicEvent[] =>
    buildAndAttack(408, 300).map((e, i) => {
      if (!e.id.startsWith("bl-")) return e;
      const row = cloud(e.id, 0, "Low");
      const op = `Microsoft.Lab/kind${i % distinct}/write`;
      return {
        ...row,
        timestamp: e.timestamp,
        canonical: { ...row.canonical!, event: { ...row.canonical!.event, action: op } },
      };
    });

  it.each([1, 40, 150])("keeps at most the operation share of build rows (%i operations)", (distinct) => {
    const sel = select(manyOperations(distinct), 600);
    const kept = count(sel, "bl");
    expect(kept).toBeLessThanOrEqual(Math.floor(600 * BUDGET_CLOUD_OPERATION) + EARLY_LOWS);
    expect(count(sel, "am")).toBe(600 - 428 - kept);
  });

  // The Low row is the only one of its operation in the selector's pool.
  const lastOfOperation = (shownOperations?: ReadonlySet<string>, extra: ForensicEvent[] = []) => {
    const events = [...buildAndAttack(408, 300), cloud("op-1", -71 * HOUR, "Low"), ...extra];
    return selectSynthesisEventsAnnotated(events, 600, () => 1, [], {
      busyPeriod: findBusyPeriod(events),
      priorityWindow: { window: findPriorityWindow(events)! },
      shownOperations,
    });
  };

  it("gives that seat up when a pinned row already shows the operation", () => {
    const shown = operationKeys([cloud("pin", 0, "Medium")]);
    expect(lastOfOperation(shown).classOf.has("op-1")).toBe(false);
  });

  it("gives that seat up to a Medium row of the same operation", () => {
    // Identity rows (failures) are first in line, so this one is the incoming row.
    const failed = cloud("same-op", 10_000, "Medium");
    failed.canonical = { ...failed.canonical!, event: { ...failed.canonical!.event, outcome: "failure" } };
    const sel = lastOfOperation(undefined, [failed]);
    expect(sel.classOf.has("same-op")).toBe(true);
    expect(sel.classOf.has("op-1")).toBe(false);
    expect(count(sel, "bl")).toBe(EARLY_LOWS);
  });

  // #4052: an earliest row the evidence guard keeps out of a seat must not block a Medium that fits it.
  it("still gives the seat to a Medium when the earliest row cannot take it", () => {
    const anchors = rows(38, "ah", 0, 20_000, "High", "vm-app");
    const medium = cloud("same-op", 10_000, "Medium");
    const info = cloud("info-op", -70 * HOUR, "Info");
    const early = ev("early-low", -80 * HOUR, "Low");
    const classOf = new Map<string, SelectionClass>(anchors.map((e) => [e.id, "anchor"]));
    classOf.set(info.id, "spread");
    const window = { startMs: BASE, endMs: BASE + HOUR, start: "", end: "" };
    seatPeriodMedium([...anchors, medium, info, early], classOf, { priorityWindow: { window } }, []);
    expect(classOf.get("same-op")).toBe("burst");
    expect(classOf.has("info-op")).toBe(false);
  });

  it("keeps a reserved command seat", () => {
    const events = buildAndAttack(408, 300);
    const command = events.find((e) => e.id === "bl-100")!;
    const sel = selectSynthesisEventsAnnotated(events, 600, () => 1, [{ event: command, shadowedBy: [] }], {
      busyPeriod: findBusyPeriod(events),
      priorityWindow: { window: findPriorityWindow(events)! },
    });
    expect(sel.classOf.get("bl-100")).toBe("command");
  });
});

// #4052: the earliest rows above Info keep a few protected seats, even when in-period Mediums wait.
describe("the earliest rows keep a protected seat (#4052)", () => {
  // A burst of High and Medium on vm-a within three clock hours, and Low rows on vm-b three hours earlier.
  const intrusion = (earlyLows: number, highs = 450, extra: ForensicEvent[] = []): ForensicEvent[] => [
    ...rows(earlyLows, "first", -3 * HOUR, 60_000, "Low", "vm-b"),
    ...rows(highs, "ah", 0, 20_000, "High", "vm-a"),
    ...rows(300, "am", 500, 30_000, "Medium", "vm-a"),
    ...extra,
  ];
  const ids = (sel: ReturnType<typeof select>, prefix: string): string[] =>
    sel.events.filter((e) => e.id.startsWith(`${prefix}-`)).map((e) => e.id);
  const firstN = (n: number): string[] => Array.from({ length: n }, (_, i) => `first-${i}`);

  it("sends the 15 earliest Low rows and gives the Mediums the rest", () => {
    const events = intrusion(20);
    const window = findPriorityWindow(events)!;
    expect(events.filter((e) => e.severity === "Medium" && inBusyPeriod(e, window))).toHaveLength(300);
    const sel = select(events, 600);
    expect(ids(sel, "first")).toEqual(firstN(15));
    expect(count(sel, "am")).toBe(600 - 450 - 15);
    expect(sel.events).toHaveLength(600);
  });

  it("bounds the allowance by a share of a small budget", () => {
    const sel = select(intrusion(20, 40), 100);
    expect(ids(sel, "first")).toEqual(firstN(5));
    expect(count(sel, "am")).toBe(100 - 40 - 5);
  });

  it("does not spend the allowance on Info or undated rows", () => {
    const info = rows(10, "info", -4 * HOUR, 1_000, "Info", "vm-b");
    const undated = [{ ...ev("undated-0", 0, "Low"), timestamp: "" }];
    const sel = select(intrusion(20, 450, [...info, ...undated]), 600);
    expect(ids(sel, "first")).toEqual(firstN(15));
  });

  // Info rows sent on request take the first "earliest" seats, so the Low rows after them hold none.
  it("seats an earliest row above Info that had no seat", () => {
    const info = rows(20, "info", -4 * HOUR, 1_000, "Info", "vm-b");
    const sel = select(intrusion(3, 599 - 3, info), 600);
    expect(ids(sel, "first")).toEqual(firstN(3));
  });

  it("counts a folded completion and its start as one row of the allowance", () => {
    const events = intrusion(20);
    const sel = selectSynthesisEventsAnnotated(events, 600, () => 1, [], {
      busyPeriod: findBusyPeriod(events),
      priorityWindow: {
        window: findPriorityWindow(events)!,
        seatedAs: (id) => (id === "first-1" ? "first-0" : undefined),
      },
    });
    // 15 shown rows: first-0 (standing for first-1) and first-2 … first-15.
    expect(ids(sel, "first")).toEqual(firstN(16).filter((id) => id !== "first-1"));
    expect(count(sel, "am")).toBe(600 - 450 - 15);
  });
});

// Digests captured from the selector before #4041: no Medium row of the window waits, so nothing moves.
describe("a case with no in-period Medium rows selects as before (#4041)", () => {
  const digest = (sel: ReturnType<typeof select>): string =>
    createHash("sha256")
      .update(JSON.stringify(sel.events.map((e) => `${e.id}:${sel.classOf.get(e.id)}`)))
      .digest("hex")
      .slice(0, 16);

  it("normal path", () => {
    expect(digest(select(buildAndAttack(408, 0), 500))).toBe("1132579d4860b99c");
  });

  it("overflow path", () => {
    expect(digest(select(buildAndAttack(700, 0), 500))).toBe("ba8d32ceb2d4bfc9");
  });
});
