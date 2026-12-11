import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ReportWriter } from "../../src/reports/reportWriter.js";
import { ScopeStore } from "../../src/analysis/scope.js";
import { FalsePositiveStore } from "../../src/analysis/falsePositive.js";
import { emptyState, type ForensicEvent, type IOC } from "../../src/analysis/stateTypes.js";
import { caseOpenState } from "../../src/routes/caseOpenState.js";
import { runReadOnly } from "../../src/storage/readOnlyScope.js";
import { caseReadRevision } from "../../src/reports/reportLiteCache.js";
import { caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";

// #3548: the analysis panels that read the full report projection (asset graph, evidence graph,
// phases, anomalies, ...) and the geo map used to load the whole case on EVERY open. They now keep
// the projection of the case's exact read revision, built on the case-open panels' shared state, so
// opening them one after another loads the case once. A projection is never older than the case.

let caseStore: CaseStore;
let stateStore: StateStore;
let writer: ReportWriter;
let plain: ReportWriter;

const event = (id: string, timestamp: string, extra: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp,
  description: `event ${id} contacted 198.51.100.7`,
  severity: "High",
  mitreTechniques: ["T1078"],
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...extra,
});

const ioc: IOC = {
  id: "i1",
  type: "ip",
  value: "198.51.100.7",
  firstSeen: "2026-06-01T00:00:00Z",
  enrichments: [{ source: "GeoIP", verdict: "unknown", fetchedAt: "2026-06-01T00:00:00Z", lat: 1, lon: 2 }],
};

async function seed(ids: string[]): Promise<void> {
  const state = emptyState("c1");
  ids.forEach((id, i) =>
    state.forensicTimeline.push(
      event(id, `2026-06-01T1${i}:00:00Z`, { srcIp: "10.0.0.5", dstIp: "198.51.100.7" }),
    ),
  );
  state.iocs.push(ioc);
  await stateStore.save(state);
}

const opts = () => ({ scope: new ScopeStore(caseStore), falsePositives: new FalsePositiveStore(caseStore) });

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-fscache-"));
  caseStore = new CaseStore(root);
  await caseStore.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(caseStore);
  writer = new ReportWriter(caseStore, stateStore, {
    ...opts(),
    sharedState: caseOpenState(caseStore, stateStore),
  });
  plain = new ReportWriter(caseStore, stateStore, opts());
  await seed(["a", "b", "c"]);
});

afterEach(() => {
  vi.restoreAllMocks();
});

const panels = (w: ReportWriter) => [
  () => w.assetGraph("c1"),
  () => w.evidenceGraph("c1"),
  () => w.lateralPaths("c1"),
  () => w.phases("c1"),
  () => w.beaconCandidates("c1"),
  () => w.anomalies("c1"),
  () => w.iocSources("c1"),
  () => w.adversaryHints("c1"),
  () => w.hostRanking("c1"),
  () => w.d3fendCountermeasures("c1"),
  () => w.attackMitigations("c1"),
  () => w.geoMap("c1"),
];

describe("full report projection kept per case read revision (#3548)", () => {
  it("opening every panel one after another loads the case once", async () => {
    const load = vi.spyOn(stateStore, "load");
    for (const open of panels(writer)) await open();
    expect(load).toHaveBeenCalledTimes(1);
  });

  it("each panel answers exactly what an uncached writer answers", async () => {
    await new ScopeStore(caseStore).save("c1", { start: "2026-06-01T10:30:00Z", end: null });
    const cached = panels(writer);
    const fresh = panels(plain);
    for (let i = 0; i < cached.length; i++) {
      expect(JSON.stringify(await cached[i]())).toBe(JSON.stringify(await fresh[i]()));
    }
  });

  it("a save, a scope edit and a false-positive mark each show on the next open", async () => {
    const ids = async () => (await writer.filteredState("c1")).forensicTimeline.map((e) => e.id);
    expect(await ids()).toEqual(["a", "b", "c"]);
    await seed(["a", "b", "c", "d"]);
    expect(await ids()).toEqual(["a", "b", "c", "d"]);
    await new ScopeStore(caseStore).save("c1", { start: "2026-06-01T11:30:00Z", end: null });
    expect(await ids()).toEqual(["c", "d"]);
    await new FalsePositiveStore(caseStore).save("c1", [
      {
        id: "event:c",
        kind: "event",
        ref: "c",
        reason: "other",
        note: "t",
        markedAt: "2026-06-02T00:00:00Z",
        markedBy: "t",
      },
    ]);
    expect(await ids()).toEqual(["d"]);
  });

  it("the geo map follows a false-positive IOC mark at once", async () => {
    expect((await writer.geoMap("c1")).markers[0]?.falsePositive).toBe(false);
    await new FalsePositiveStore(caseStore).save("c1", [
      {
        id: "ioc:198.51.100.7",
        kind: "ioc",
        ref: "198.51.100.7",
        reason: "other",
        note: "t",
        markedAt: "2026-06-02T00:00:00Z",
        markedBy: "t",
      },
    ]);
    expect((await writer.geoMap("c1")).markers[0]?.falsePositive).toBe(true);
  });

  it("a caller that leaves ends only its own wait", async () => {
    const ac = new AbortController();
    ac.abort();
    await expect(writer.phases("c1", ac.signal)).rejects.toThrow();
    await expect(writer.phases("c1")).resolves.toBeDefined();
  });

  it("inside a read-only preview nothing is kept or shared", async () => {
    await writer.filteredState("c1");
    const load = vi.spyOn(stateStore, "load");
    await runReadOnly(async () => {
      await writer.filteredState("c1");
      await writer.geoMap("c1");
    });
    expect(load).toHaveBeenCalledTimes(2);
  });

  it("without a shared reader every open still loads the case (unchanged path)", async () => {
    const load = vi.spyOn(stateStore, "load");
    await plain.phases("c1");
    await plain.anomalies("c1");
    await plain.geoMap("c1");
    expect(load).toHaveBeenCalledTimes(3);
  });

  it("a write submitted while the revision is being read leaves it unknown: no hit, nothing kept", async () => {
    const dbPath = stateStore.databasePath("c1");
    expect(await caseReadRevision(caseStore, dbPath, "c1")).not.toBeNull();
    const real = caseSqliteWorker.writeSequence.bind(caseSqliteWorker);
    let calls = 0;
    vi.spyOn(caseSqliteWorker, "writeSequence").mockImplementation((p: string) =>
      calls++ === 0 ? real(p) : real(p) + 1,
    );
    expect(await caseReadRevision(caseStore, dbPath, "c1")).toBeNull();
  });
});
