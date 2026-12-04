import { describe, it, expect } from "vitest";
import {
  readSecondLookWindow,
  resolveSecondLookWindow,
  secondLookLeadReasons,
  secondLookCoverageNote,
} from "../../src/analysis/ai/secondLookRun.js";
import type { SuperWindowPage, SuperWindowPageQuery } from "../../src/analysis/superWindowPage.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { SecondLookPlan, SecondLookRequest } from "../../src/analysis/secondLook.js";

// #3290: the second look's read of the active window. It used to be ONE store query with no limit,
// which the store answers with its default 500-row page — so only the earliest 500 rows of a busy
// window were ever searched, and a request whose match sat later became a false collection lead.
// #3345: the read hands each page on and keeps none of it; matching happens page by page.

const row = (i: number): ForensicEvent => ({
  id: `r${i}`,
  timestamp: new Date(Date.parse("2026-05-20T09:00:00.000Z") + i * 1000).toISOString(),
  description: `row ${i}`,
  severity: "Info",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});

/**
 * A store with `n` rows that serves pages of at most `clamp` rows, the way the real one caps a page.
 * Its cursor is the next row's index; the total comes with the first page only, as the real one's.
 * Every page is a fresh array, built on demand, so the 100k-row fake costs no more than one page.
 */
function fakeStore(n: number, clamp = Infinity, make: (i: number) => ForensicEvent = row) {
  const calls: SuperWindowPageQuery[] = [];
  return {
    calls,
    async windowPage(_caseId: string, q: SuperWindowPageQuery): Promise<SuperWindowPage> {
      calls.push(q);
      const start = q.cursor?.afterRowId ?? 0;
      const end = Math.min(n, start + Math.min(q.limit, clamp));
      const events = Array.from({ length: end - start }, (_, k) => make(start + k));
      return {
        events,
        nextCursor: end < n ? { phase: "dated", afterMs: 0, afterRowId: end } : null,
        ...(q.cursor ? {} : { total: n }),
      };
    },
  };
}

async function readAll(
  store:
    | ReturnType<typeof fakeStore>
    | { windowPage: (c: string, q: SuperWindowPageQuery) => Promise<SuperWindowPage> },
  window: { from?: string; to?: string },
  opts: Parameters<typeof readSecondLookWindow>[4],
) {
  const rows: ForensicEvent[] = [];
  const coverage = await readSecondLookWindow(store, "c1", window, (page) => rows.push(...page), opts);
  return { rows, ...coverage };
}

describe("readSecondLookWindow", () => {
  it("pages through the whole window and keeps the window bounds on every page", async () => {
    const store = fakeStore(25);
    const window = { from: "2026-05-20T09:00:00.000Z", to: "2026-05-20T11:00:00.000Z" };
    const read = await readAll(store, window, { pageRows: 10, rowBudget: 100 });
    expect(read.rows.map((e) => e.id)).toEqual(Array.from({ length: 25 }, (_, i) => `r${i}`));
    expect(read.searchedRows).toBe(25);
    expect(read.windowRows).toBe(25);
    expect(store.calls.every((q) => q.from === window.from && q.to === window.to)).toBe(true);
  });

  it("stops at the row budget and says how much of the window it read", async () => {
    const read = await readAll(fakeStore(25), {}, { pageRows: 10, rowBudget: 12 });
    expect(read.rows).toHaveLength(12);
    expect(read.searchedRows).toBe(12);
    expect(read.windowRows).toBe(25);
  });

  it("follows the store's cursor when it clamps a page", async () => {
    const read = await readAll(fakeStore(25, 4), {}, { pageRows: 10, rowBudget: 100 });
    expect(read.rows.map((e) => e.id)).toEqual(Array.from({ length: 25 }, (_, i) => `r${i}`));
  });

  it("stops on an empty page even when the total says more rows exist", async () => {
    let calls = 0;
    const store = {
      async windowPage(): Promise<SuperWindowPage> {
        calls += 1;
        return { events: [], nextCursor: { phase: "dated", afterMs: 0, afterRowId: 0 }, total: 50 };
      },
    };
    const read = await readAll(store, {}, { pageRows: 10, rowBudget: 100 });
    expect(calls).toBe(1);
    expect(read.searchedRows).toBe(0);
    expect(read.windowRows).toBe(50);
  });

  it("checks for a cancel between pages", async () => {
    const controller = new AbortController();
    const inner = fakeStore(25);
    const store = {
      async windowPage(caseId: string, q: SuperWindowPageQuery): Promise<SuperWindowPage> {
        const page = await inner.windowPage(caseId, q);
        controller.abort();
        return page;
      },
    };
    await expect(
      readAll(store, {}, { pageRows: 10, rowBudget: 100, signal: controller.signal }),
    ).rejects.toThrow();
    expect(inner.calls).toHaveLength(1);
  });

  it("hands each page on and lets go of it before the next is read (#3345)", async () => {
    const store = fakeStore(50);
    const seen: (readonly ForensicEvent[])[] = [];
    await readSecondLookWindow(store, "c1", {}, (page) => seen.push(page), { pageRows: 10 });
    expect(seen.map((p) => p.length)).toEqual([10, 10, 10, 10, 10]);
    // Five distinct arrays, one per page: nothing accumulated them into one pool.
    expect(new Set(seen).size).toBe(5);
  });
});

describe("resolveSecondLookWindow (#3345)", () => {
  const beacon: SecondLookRequest = {
    source: "model",
    tag: "[second-look: model1]",
    label: "beacon",
    keywords: ["evil.example.test"],
    reason: "beacon to evil.example.test",
  };
  const N = 100_000;
  const late = (i: number): ForensicEvent =>
    i === 93_000 ? { ...row(i), description: "dns query evil.example.test", asset: "WS01" } : row(i);

  it("finds a match 93,000 rows into a 100,000-row window: no lead, and the row is promotable", async () => {
    const out = await resolveSecondLookWindow(
      fakeStore(N, Infinity, late),
      "c1",
      {},
      {
        requests: [beacon],
        omitted: [],
        forensicEventIds: new Set(),
      },
    );
    expect(out.coverage).toEqual({ searchedRows: N, windowRows: N });
    expect(out.resolutions[0].matchedEventIds).toEqual(["r93000"]);
    expect(out.resolutions[0].promotable.map((e) => e.id)).toEqual(["r93000"]);
  });

  it("keeps the omitted forensic copy of a row and skips its super-timeline twin and pending lab rows", async () => {
    const forensic = { ...late(93_000), description: "dns query evil.example.test (graded)" };
    const lab: ForensicEvent = {
      ...row(5),
      id: "lab1",
      origin: "lab",
      description: "evil.example.test in a sandbox",
    };
    const out = await resolveSecondLookWindow(
      fakeStore(N, Infinity, late),
      "c1",
      {},
      {
        requests: [beacon],
        omitted: [forensic, lab],
        forensicEventIds: new Set(["r93000"]),
      },
    );
    // Matched, so not a lead — but already analysed, so nothing to promote.
    expect(out.resolutions[0].matchedEventIds).toEqual(["r93000"]);
    expect(out.resolutions[0].promotable).toEqual([]);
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
