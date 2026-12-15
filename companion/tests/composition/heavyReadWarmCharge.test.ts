import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ReportWriter } from "../../src/reports/reportWriter.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { caseOpenState, caseOpenStateHeldCurrent } from "../../src/routes/caseOpenState.js";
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
  const make = (held: boolean) =>
    createHeavyReadBudget({
      countEvents: async () => 1000,
      probe: () => ({ availableBytes: 8 * GB }),
      holdsCopy: (_caseId, copy) => held && copy === "full",
    });

  it("is the count times the warm figure when the listed path's copy is held", async () => {
    const budget = make(true);
    expect(budget.warmCost("c1", "/host-ranking")).toBeUndefined(); // never counted yet
    await budget.estimate("c1");
    expect(budget.warmCost("c1", "/host-ranking")).toBe(1000 * HEAVY_READ_WARM_BYTES_PER_EVENT);
  });

  it("has none for an unlisted path, a copy not held, or without the hint", async () => {
    const held = make(true);
    await held.estimate("c1");
    expect(held.warmCost("c1", "/cockpit")).toBeUndefined();
    expect(held.warmCost("c1", "/hypotheses")).toBeUndefined(); // "open", not held in this stub
    const cold = make(false);
    await cold.estimate("c1");
    expect(cold.warmCost("c1", "/host-ranking")).toBeUndefined();
    const none = createHeavyReadBudget({ countEvents: async () => 1000 });
    await none.estimate("c1");
    expect(none.warmCost("c1", "/host-ranking")).toBeUndefined();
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

  it("says each copy is held once it is read, and not after a write", async () => {
    expect(caseOpenStateHeldCurrent(state, "c1")).toBe(false);
    expect(writer.holdsKeptState("c1", "full")).toBe(false);
    expect(writer.holdsKeptState("c1", "slim")).toBe(false);
    await writer.hostRanking("c1"); // full projection over the shared raw copy
    await writer.timelineGaps("c1"); // slim
    expect(caseOpenStateHeldCurrent(state, "c1")).toBe(true);
    expect(writer.holdsKeptState("c1", "full")).toBe(true);
    expect(writer.holdsKeptState("c1", "slim")).toBe(true);
    await seed(["a", "b"]);
    expect(caseOpenStateHeldCurrent(state, "c1")).toBe(false);
    expect(writer.holdsKeptState("c1", "full")).toBe(false);
    expect(writer.holdsKeptState("c1", "slim")).toBe(false);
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
