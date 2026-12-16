import { describe, it, expect } from "vitest";
import { selectSynthesisEventsAnnotated } from "../../src/analysis/synthSelect.js";
import { findBusyPeriod, inBusyPeriod } from "../../src/analysis/synthBusyPeriod.js";
import type { ForensicEvent, Severity } from "../../src/analysis/stateTypes.js";

// #3708: on a large cloud case the anchors overflow the cap. The busy attack period must keep a
// guaranteed share of the seats, and its Medium identity rows must get seats at all.

const BASE = Date.parse("2026-03-08T00:00:00Z");
const HOUR = 3_600_000;
const at = (ms: number): string => new Date(BASE + ms).toISOString();

function ev(id: string, ms: number, severity: Severity, extra: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp: at(ms),
    description: `row ${id}`,
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...extra,
  };
}

const signIn = (id: string, ms: number): ForensicEvent =>
  ev(id, ms, "Medium", {
    description: `Entra sign-in failure for admin@example.test from 192.0.2.${(ms / 60_000) % 250}`,
    canonical: {
      schemaVersion: 1,
      event: { category: "authentication", type: "logon", action: "sign-in", outcome: "failure" },
      evidence: { rawRecords: [{ source: "entra-signin", locator: "record:1" }] },
      producer: { importer: "entra", parserVersion: "1", mappingVersion: "test" },
    } as unknown as ForensicEvent["canonical"],
  });

/** Two days of quiet build (one-off High rows, rare) then a 5-hour attack burst (repeated High + Medium). */
function caseRows(): ForensicEvent[] {
  const out: ForensicEvent[] = [];
  for (let i = 0; i < 100; i++)
    out.push(ev(`build-${String(i).padStart(3, "0")}`, Math.floor(i * 0.48 * HOUR), "High"));
  for (let i = 0; i < 300; i++)
    out.push(ev(`atk-${String(i).padStart(3, "0")}`, 60 * HOUR + i * 60_000, "High"));
  for (let i = 0; i < 20; i++)
    out.push(ev(`med-${String(i).padStart(2, "0")}`, 60 * HOUR + i * 7 * 60_000 + 30_000, "Medium"));
  for (let i = 0; i < 5; i++) out.push(signIn(`spray-${i}`, 61 * HOUR + i * 120_000 + 10_000));
  return out;
}

// Build rows are one-offs (rare); attack rows repeat (common) — the bias that sent the build to the model.
const rarityOf = (e: ForensicEvent): number => (e.id.startsWith("build") ? 1 : 0.05);

describe("busy-period share in the overflow branch (#3708)", () => {
  const rows = caseRows();
  const period = findBusyPeriod(rows)!;

  it("detects the attack hours", () => {
    expect(period).not.toBeNull();
    expect(period.start).toBe(at(60 * HOUR));
  });

  it("without the period the build rows take the anchor seats (the reported bug)", () => {
    const sel = selectSynthesisEventsAnnotated(rows, 60, rarityOf);
    const inside = sel.events.filter((e) => inBusyPeriod(e, period)).length;
    expect(inside).toBeLessThan(10);
    expect(sel.events.some((e) => e.severity === "Medium" && inBusyPeriod(e, period))).toBe(false);
  });

  it("gives the busy period at least half of the anchor seats and seats its Medium rows", () => {
    const sel = selectSynthesisEventsAnnotated(rows, 60, rarityOf, [], { busyPeriod: period });
    expect(sel.events).toHaveLength(60);
    const anchors = sel.events.filter((e) => sel.classOf.get(e.id) === "anchor");
    const insideAnchors = anchors.filter((e) => inBusyPeriod(e, period));
    expect(insideAnchors.length).toBeGreaterThanOrEqual(Math.floor(anchors.length / 2));
    expect(sel.counts.burst).toBe(6);
    // Identity rows (failed sign-ins) lead the Medium reserve.
    const burst = sel.events.filter((e) => sel.classOf.get(e.id) === "burst").map((e) => e.id);
    expect(burst.filter((id) => id.startsWith("spray"))).toHaveLength(5);
    // The build is still represented.
    expect(sel.events.some((e) => e.id.startsWith("build"))).toBe(true);
  });

  it("never gives a Critical row's seat away", () => {
    const crit = Array.from({ length: 40 }, (_, i) => ev(`crit-${i}`, i * HOUR, "Critical"));
    const sel = selectSynthesisEventsAnnotated([...rows, ...crit], 60, rarityOf, [], { busyPeriod: period });
    const kept = new Set(sel.events.map((e) => e.id));
    expect(crit.every((e) => kept.has(e.id))).toBe(true);
  });

  it("changes nothing when the pool fits the cap", () => {
    const small = rows.slice(0, 50);
    const a = selectSynthesisEventsAnnotated(small, 60, rarityOf);
    const b = selectSynthesisEventsAnnotated(small, 60, rarityOf, [], { busyPeriod: period });
    expect(b.events.map((e) => e.id)).toEqual(a.events.map((e) => e.id));
  });

  it("changes nothing on the normal (non-overflow) branch", () => {
    const fewAnchors = rows
      .filter((e) => e.severity !== "High" || e.id < "atk-010")
      .concat(Array.from({ length: 200 }, (_, i) => ev(`low-${i}`, 60 * HOUR + i * 60_000 + 5_000, "Low")));
    const a = selectSynthesisEventsAnnotated(fewAnchors, 60, rarityOf);
    const b = selectSynthesisEventsAnnotated(fewAnchors, 60, rarityOf, [], { busyPeriod: period });
    expect(b.events.map((e) => e.id)).toEqual(a.events.map((e) => e.id));
  });

  it("a cloud-operation swap never takes back the period's reserved anchors", () => {
    const consent = (id: string, ms: number, severity: Severity, op: string): ForensicEvent =>
      ev(id, ms, severity, {
        description: `M365 audit: ${op} by ${id}@example.test`,
        canonical: {
          schemaVersion: 1,
          event: { category: "cloud", type: "directory-change", action: op },
          evidence: { rawRecords: [{ source: "m365-ual", locator: "record:1" }] },
          producer: { importer: "m365", parserVersion: "1", mappingVersion: "test" },
        } as unknown as ForensicEvent["canonical"],
      });
    const rows2: ForensicEvent[] = [];
    for (let i = 0; i < 40; i++) rows2.push(ev(`build-${String(i).padStart(3, "0")}`, i * HOUR, "High"));
    for (let i = 0; i < 10; i++)
      rows2.push(
        consent(`op-${i}`, i * HOUR + 1_000, "Low", `Distinct operation ${String.fromCharCode(97 + i)}`),
      );
    for (let i = 0; i < 100; i++)
      rows2.push(
        consent(
          `atk-${String(i).padStart(3, "0")}`,
          60 * HOUR + i * 60_000,
          "High",
          "Consent to application",
        ),
      );
    const p2 = findBusyPeriod(rows2)!;
    expect(p2).not.toBeNull();
    const sel = selectSynthesisEventsAnnotated(rows2, 60, rarityOf, [], { busyPeriod: p2 });
    const anchors = sel.events.filter((e) => sel.classOf.get(e.id) === "anchor");
    // 48 anchor seats (60 less the 12 earliest), half of them held for the period.
    expect(anchors.filter((e) => inBusyPeriod(e, p2)).length).toBeGreaterThanOrEqual(24);
  });

  it("a busiest-period Medium row does not also spend a command reserve seat", () => {
    const medRow = rows.find((e) => e.id === "spray-0")!;
    const other = rows.find((e) => e.id === "med-19")!;
    const sel = selectSynthesisEventsAnnotated(
      rows,
      60,
      rarityOf,
      [
        { event: medRow, shadowedBy: [] },
        { event: other, shadowedBy: [] },
      ],
      { busyPeriod: period, cap: 1 },
    );
    expect(sel.classOf.get("spray-0")).toBe("burst");
    expect(sel.classOf.get("med-19")).toBe("command");
  });
});
