import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  SUPER_CAP_UNLIMITED,
  isSuperCapUnlimited,
  superTimelineCap,
} from "../../src/analysis/superTimelineCap.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { CaseStore } from "../../src/storage/caseStore.js";

// #4384: 0 keeps every row. The default stays 100,000.
const cap = (v?: string): number => superTimelineCap(v === undefined ? {} : { DFIR_SUPERTIMELINE_MAX: v });

describe("superTimelineCap", () => {
  it("defaults to 100,000 and reads a positive number", () => {
    expect(cap()).toBe(100_000);
    expect(cap("250")).toBe(250);
    expect(cap(" 250 ")).toBe(250);
    expect(cap("250.9")).toBe(250);
  });

  it("0 means no limit, and is a number the store worker accepts", () => {
    for (const v of ["0", " 0 ", "00"]) expect(cap(v)).toBe(SUPER_CAP_UNLIMITED);
    expect(Number.isFinite(SUPER_CAP_UNLIMITED)).toBe(true); // the worker reads a non-finite cap as the default
    expect(isSuperCapUnlimited(cap("0"))).toBe(true);
    expect(isSuperCapUnlimited(cap())).toBe(false);
  });

  it("an emptied field is the default, never no limit", () => {
    for (const v of ["", "   "]) expect(cap(v)).toBe(100_000);
  });

  it("a value that is not a row count is the default, never a cap that empties the store", () => {
    for (const v of ["nope", "-1", "0.5", "Infinity", "NaN", "100k"]) expect(cap(v)).toBe(100_000);
  });
});

describe("a store with the limit set to 0", () => {
  let root: string;
  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), "super-cap-"));
  });
  afterEach(() => rm(root, { recursive: true, force: true }));

  const row = (i: number): ForensicEvent => ({
    id: `e${i}`,
    timestamp: "2026-01-01T00:00:00Z",
    description: `row ${i}`,
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  });

  it("keeps every row and records no eviction, where a small limit drops the oldest", async () => {
    const cases = new CaseStore(root);
    for (const caseId of ["all", "small"])
      await cases.createCase({ caseId, name: caseId, investigator: "alice", aiProvider: null });
    const rows = Array.from({ length: 30 }, (_, i) => row(i));

    const all = new SuperTimelineStore(cases, cap("0"));
    await all.append("all", rows.slice(0, 15));
    const kept = await all.appendReporting("all", rows.slice(15));
    expect(kept.evicted).toMatchObject({ count: 0 });
    expect(await all.meta("all")).toMatchObject({ rows: 30, evictedTotal: 0 });

    const small = new SuperTimelineStore(cases, cap("10"));
    await small.append("small", rows);
    expect(await small.meta("small")).toMatchObject({ rows: 10, evictedTotal: 20 });
  });
});
