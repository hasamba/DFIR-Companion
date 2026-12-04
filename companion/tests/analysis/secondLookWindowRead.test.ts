import { describe, it, expect } from "vitest";
import {
  readSecondLookWindow,
  secondLookLeadReasons,
  secondLookCoverageNote,
} from "../../src/analysis/ai/secondLookRun.js";
import type { SuperQuery, SuperQueryResult } from "../../src/analysis/superTimeline.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { SecondLookPlan, SecondLookRequest } from "../../src/analysis/secondLook.js";

// #3290: the second look's read of the active window. It used to be ONE store query with no limit,
// which the store answers with its default 500-row page — so only the earliest 500 rows of a busy
// window were ever searched, and a request whose match sat later became a false collection lead.

const row = (i: number): ForensicEvent => ({
  id: `r${i}`,
  timestamp: new Date(Date.parse("2026-05-20T09:00:00.000Z") + i * 1000).toISOString(),
  description: `row ${i}`,
  severity: "Info",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});

/** A store with `n` rows that serves pages of at most `clamp` rows, the way the real one caps a page. */
function fakeStore(n: number, clamp = Infinity) {
  const rows = Array.from({ length: n }, (_, i) => row(i));
  const calls: SuperQuery[] = [];
  return {
    calls,
    async query(_caseId: string, q: SuperQuery): Promise<SuperQueryResult> {
      calls.push(q);
      const offset = q.offset ?? 0;
      const limit = Math.min(q.limit ?? 500, clamp);
      return {
        events: rows.slice(offset, offset + limit),
        total: rows.length,
        origins: [],
        hosts: [],
        labelsAvailable: [],
      };
    },
  };
}

describe("readSecondLookWindow", () => {
  it("pages through the whole window and keeps the window bounds on every page", async () => {
    const store = fakeStore(25);
    const window = { from: "2026-05-20T09:00:00.000Z", to: "2026-05-20T11:00:00.000Z" };
    const read = await readSecondLookWindow(store, "c1", window, { pageRows: 10, rowBudget: 100 });
    expect(read.rows.map((e) => e.id)).toEqual(Array.from({ length: 25 }, (_, i) => `r${i}`));
    expect(read.searchedRows).toBe(25);
    expect(read.windowRows).toBe(25);
    expect(store.calls.every((q) => q.from === window.from && q.to === window.to)).toBe(true);
  });

  it("stops at the row budget and says how much of the window it read", async () => {
    const read = await readSecondLookWindow(fakeStore(25), "c1", {}, { pageRows: 10, rowBudget: 12 });
    expect(read.rows).toHaveLength(12);
    expect(read.searchedRows).toBe(12);
    expect(read.windowRows).toBe(25);
  });

  it("advances by the rows the store returned when it clamps a page", async () => {
    const read = await readSecondLookWindow(fakeStore(25, 4), "c1", {}, { pageRows: 10, rowBudget: 100 });
    expect(read.rows.map((e) => e.id)).toEqual(Array.from({ length: 25 }, (_, i) => `r${i}`));
  });

  it("stops on an empty page even when the total says more rows exist", async () => {
    const store = {
      async query(): Promise<SuperQueryResult> {
        return { events: [], total: 50, origins: [], hosts: [], labelsAvailable: [] };
      },
    };
    const read = await readSecondLookWindow(store, "c1", {}, { pageRows: 10, rowBudget: 100 });
    expect(read.searchedRows).toBe(0);
    expect(read.windowRows).toBe(50);
  });

  it("checks for a cancel between pages", async () => {
    const controller = new AbortController();
    const inner = fakeStore(25);
    const store = {
      async query(caseId: string, q: SuperQuery): Promise<SuperQueryResult> {
        const page = await inner.query(caseId, q);
        controller.abort();
        return page;
      },
    };
    await expect(
      readSecondLookWindow(store, "c1", {}, { pageRows: 10, rowBudget: 100, signal: controller.signal }),
    ).rejects.toThrow();
    expect(inner.calls).toHaveLength(1);
  });
});

describe("the cut-short disclosure", () => {
  const lead = (reason: string): SecondLookRequest => ({
    source: "model",
    tag: "[second-look: model1]",
    label: reason,
    keywords: ["evil.example.test"],
    reason,
  });
  const plan = { leads: [lead("beacon to evil.example.test")] } as unknown as SecondLookPlan;

  it("leaves the lead words alone when the whole window was read", () => {
    expect(secondLookCoverageNote({ searchedRows: 900, windowRows: 900 })).toBe("");
    expect(secondLookLeadReasons(plan, { searchedRows: 900, windowRows: 900 })).toEqual([
      "beacon to evil.example.test",
    ]);
  });

  it("says a lead means no match in the rows read, not nothing anywhere, when the read was cut short", () => {
    const [reason] = secondLookLeadReasons(plan, { searchedRows: 100_000, windowRows: 240_000 });
    expect(reason).toContain("beacon to evil.example.test");
    expect(reason).toContain("100,000 of 240,000");
  });
});
