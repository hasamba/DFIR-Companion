import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp, utimes } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ReportWriter } from "../../src/reports/reportWriter.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { caseOpenState, caseOpenStateHeldRevision } from "../../src/routes/caseOpenState.js";
import { beforeWholeCaseBuild, runWithWholeCaseBuildGuard } from "../../src/analysis/wholeCaseLoadLimit.js";
import {
  HEAVY_READ_WARM_BYTES_PER_EVENT,
  HEAVY_READ_FLOOR_BYTES_PER_EVENT,
  createHeavyReadBudget,
} from "../../src/composition/heavyReadMemoryBudget.js";
import { HEAVY_READ_WARM_ROUTES } from "../../src/composition/heavyReadWarmRoutes.js";
import { HEAVY_READ_FULL_ESTIMATE_PATHS, HEAVY_READ_PATHS } from "../../src/composition/heavyReadGate.js";

// #3625: the pieces behind the heavy-read gate's warm charge: the route list, the budget's charge,
// the kept copies' "held at the current revision" hints, and the guard every whole-case build waits on.

const GB = 1024 ** 3;

describe("warm route list (#3625)", () => {
  it("lists only gated paths, and never the Word report", () => {
    for (const path of HEAVY_READ_WARM_ROUTES.keys()) {
      expect(HEAVY_READ_PATHS.has(path), path).toBe(true);
      expect(HEAVY_READ_FULL_ESTIMATE_PATHS.has(path), path).toBe(false);
    }
  });

  it("keeps the reads with other heavy work on the flat charge", () => {
    for (const path of ["/cockpit", "/ioc-risk", "/swimlane", "/evidence-graph", "/state", "/tls-graph"])
      expect(HEAVY_READ_WARM_ROUTES.has(path), path).toBe(false);
  });

  it("charges far less than the floor", () => {
    expect(HEAVY_READ_WARM_BYTES_PER_EVENT * 4).toBeLessThanOrEqual(HEAVY_READ_FLOOR_BYTES_PER_EVENT);
  });
});

describe("budget warm charge (#3625)", () => {
  const make = (kept: string | null) =>
    createHeavyReadBudget({
      countEvents: async () => 1000,
      probe: () => ({ availableBytes: 8 * GB }),
      readRevision: async () => "rev-2",
      keptRevision: (_caseId, copy) => (copy === "full" ? kept : null),
    });

  it("is the count times the warm figure when the copy is kept at exactly the read's revision", async () => {
    const budget = make("rev-2");
    expect(budget.warmCost("c1", "/host-ranking", "rev-2")).toBeUndefined(); // never counted yet
    await budget.estimate("c1");
    expect(await budget.revision("c1")).toBe("rev-2");
    expect(budget.warmCost("c1", "/host-ranking", "rev-2")).toBe(1000 * HEAVY_READ_WARM_BYTES_PER_EVENT);
  });

  it("has none for an unlisted path, another revision, an unknown one, or without the hint", async () => {
    const kept = make("rev-2");
    await kept.estimate("c1");
    expect(kept.warmCost("c1", "/cockpit", "rev-2")).toBeUndefined();
    expect(kept.warmCost("c1", "/hypotheses", "rev-2")).toBeUndefined(); // "open": none kept in this stub
    expect(kept.warmCost("c1", "/host-ranking", "rev-3")).toBeUndefined();
    expect(kept.warmCost("c1", "/host-ranking", null)).toBeUndefined();
    const stale = make("rev-1");
    await stale.estimate("c1");
    expect(stale.warmCost("c1", "/host-ranking", "rev-2")).toBeUndefined();
    const none = createHeavyReadBudget({ countEvents: async () => 1000 });
    await none.estimate("c1");
    expect(await none.revision("c1")).toBeNull();
    expect(none.warmCost("c1", "/host-ranking", "rev-2")).toBeUndefined();
  });

  it("an unreadable revision is unknown, never an error", async () => {
    const budget = createHeavyReadBudget({
      countEvents: async () => 1,
      readRevision: () => Promise.reject(new Error("stat failed")),
    });
    expect(await budget.revision("c1")).toBeNull();
  });
});

describe("whole-case build guard (#3625)", () => {
  it("resolves at once outside a guarded read", async () => {
    await expect(beforeWholeCaseBuild()).resolves.toBeUndefined();
  });

  it("waits for the guard inside one, at any depth", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const steps: string[] = [];
    const run = runWithWholeCaseBuildGuard(
      () => gate,
      async () => {
        await Promise.resolve();
        await beforeWholeCaseBuild();
        steps.push("built");
      },
    );
    await new Promise((r) => setTimeout(r, 20));
    expect(steps).toEqual([]);
    release();
    await run;
    expect(steps).toEqual(["built"]);
  });
});

describe("kept-copy hints and guarded builds on real stores (#3625)", () => {
  let cases: CaseStore;
  let state: StateStore;
  let writer: ReportWriter;

  const event = (id: string): ForensicEvent => ({
    id,
    timestamp: "2026-06-01T10:00:00Z",
    description: `event ${id} on HOST-1`,
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: "HOST-1",
  });

  async function seed(ids: string[]): Promise<void> {
    const s = emptyState("c1");
    ids.forEach((id) => s.forensicTimeline.push(event(id)));
    await state.save(s);
  }

  beforeEach(async () => {
    cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-warm-")));
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    state = new StateStore(cases);
    writer = new ReportWriter(cases, state, { sharedState: caseOpenState(cases, state) });
    await seed(["a"]);
  });

  it("names each kept copy's revision once it is read, and none after a write", async () => {
    const reader = caseOpenState(cases, state);
    expect(caseOpenStateHeldRevision(state, "c1")).toBeNull();
    expect(writer.keptRevision("c1", "full")).toBeNull();
    expect(writer.keptRevision("c1", "slim")).toBeNull();
    await writer.hostRanking("c1"); // full projection over the shared raw copy
    await writer.timelineGaps("c1"); // slim
    const now = await reader.readRevision("c1");
    expect(now).not.toBeNull();
    expect(caseOpenStateHeldRevision(state, "c1")).toBe(now);
    expect(writer.keptRevision("c1", "full")).toBe(now);
    expect(writer.keptRevision("c1", "slim")).toBe(now);
    await seed(["a", "b"]);
    expect(caseOpenStateHeldRevision(state, "c1")).toBeNull();
    expect(writer.keptRevision("c1", "full")).toBeNull();
    expect(writer.keptRevision("c1", "slim")).toBeNull();
  });

  it("a case.json edit (no database write) moves the read's revision off the kept one", async () => {
    await writer.hostRanking("c1");
    const before = await caseOpenState(cases, state).readRevision("c1");
    expect(writer.keptRevision("c1", "full")).toBe(before);
    const meta = cases.caseMetaPath("c1");
    const later = new Date(Date.now() + 5000);
    await utimes(meta, later, later);
    const after = await caseOpenState(cases, state).readRevision("c1");
    expect(after).not.toBe(before);
    expect(writer.keptRevision("c1", "full")).not.toBe(after); // so the read gets no warm charge
  });

  it("a guarded read that misses every kept copy waits before the case is loaded", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let done = false;
    const read = runWithWholeCaseBuildGuard(
      () => gate,
      () => writer.hostRanking("c1").then(() => (done = true)),
    );
    await new Promise((r) => setTimeout(r, 50));
    expect(done).toBe(false);
    release();
    await read;
    expect(done).toBe(true);
  });

  it("a guarded read on held copies never waits", async () => {
    await writer.hostRanking("c1");
    const never = new Promise<void>(() => undefined);
    await runWithWholeCaseBuildGuard(
      () => never,
      () => writer.hostRanking("c1"),
    );
  });
});
