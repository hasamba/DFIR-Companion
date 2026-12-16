import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { buildRuntimePipeline, createApp } from "../../src/server.js";
import { ReportWriter } from "../../src/reports/reportWriter.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { WorkTracker } from "../../src/analysis/pendingWork.js";

// The heavy-read gate holds a slot for a client that left until the work it started is no longer
// tracked (composition/heavyReadGate.ts). The case-open derives now run in slices, so a derive that is
// not tracked let the gate free the slot at its first yield while the derive kept running and kept
// the case's state copies alive. Every sliced derive at case open must be tracked work.

/** The work count of the request's gate tracker, read when a sliced derive starts. */
const pendingAtDerive = new Map<string, number>();
let gateTracker: WorkTracker | undefined;

function record(name: string): void {
  pendingAtDerive.set(name, gateTracker?.pending ?? -1);
}

vi.mock("../../src/analysis/assetGraphYielding.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/analysis/assetGraphYielding.js")>();
  return {
    ...real,
    buildAssetGraphYielding: (...args: Parameters<typeof real.buildAssetGraphYielding>) => {
      record("asset-graph");
      return real.buildAssetGraphYielding(...args);
    },
  };
});
vi.mock("../../src/analysis/sharedHostLinks.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/analysis/sharedHostLinks.js")>();
  return {
    ...real,
    evidenceGraphReadYielding: (...args: Parameters<typeof real.evidenceGraphReadYielding>) => {
      record("evidence-graph");
      return real.evidenceGraphReadYielding(...args);
    },
  };
});
vi.mock("../../src/analysis/hostRankingYielding.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/analysis/hostRankingYielding.js")>();
  return {
    ...real,
    rankHostsYielding: (...args: Parameters<typeof real.rankHostsYielding>) => {
      record("host-ranking");
      return real.rankHostsYielding(...args);
    },
  };
});
vi.mock("../../src/analysis/iocRiskYielding.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/analysis/iocRiskYielding.js")>();
  return {
    ...real,
    scoreIocsFromStateYielding: (...args: Parameters<typeof real.scoreIocsFromStateYielding>) => {
      record("ioc-risk");
      return real.scoreIocsFromStateYielding(...args);
    },
  };
});
vi.mock("../../src/analysis/knownUnknownsYielding.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/analysis/knownUnknownsYielding.js")>();
  return {
    ...real,
    buildKnownUnknownItemsYielding: (...args: Parameters<typeof real.buildKnownUnknownItemsYielding>) => {
      record("known-unknowns");
      return real.buildKnownUnknownItemsYielding(...args);
    },
  };
});
vi.mock("../../src/analysis/cockpitStoryYielding.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/analysis/cockpitStoryYielding.js")>();
  return {
    ...real,
    deriveCockpitStoryYielding: (...args: Parameters<typeof real.deriveCockpitStoryYielding>) => {
      record("cockpit");
      return real.deriveCockpitStoryYielding(...args);
    },
  };
});

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-sliced-slot-"));
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const pipeline = buildRuntimePipeline({
    stateStore,
    store: cases,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const reportWriter = new ReportWriter(cases, stateStore);
  const app = createApp(cases, { stateStore, pipeline, reportWriter, aiConfigured: false });
  await request(app)
    .post("/cases")
    .send({ caseId: "c1", name: "Case", investigator: "Owner", aiProvider: null });
  await stateStore.save({
    ...emptyState("c1"),
    forensicTimeline: [
      {
        id: "e1",
        timestamp: "2026-07-30T09:00:00.000Z",
        asset: "ws-01",
        description: "Process created: powershell.exe -enc AAAA",
        severity: "High",
        mitreTechniques: ["T1059.001"],
        relatedFindingIds: [],
        sourceScreenshots: [],
      },
    ],
    updatedAt: "2026-07-30T10:00:00.000Z",
  });
  return app;
}

beforeEach(() => {
  pendingAtDerive.clear();
  gateTracker = undefined;
  const run = WorkTracker.prototype.run;
  vi.spyOn(WorkTracker.prototype, "run").mockImplementation(function <T>(this: WorkTracker, fn: () => T): T {
    gateTracker = this; // the gate runs the request's handlers inside its own tracker
    return run.call(this, fn) as T;
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("sliced case-open derives are tracked work for the heavy-read gate", () => {
  it.each([
    ["asset-graph", "/cases/c1/asset-graph"],
    ["evidence-graph", "/cases/c1/evidence-graph"],
    ["host-ranking", "/cases/c1/host-ranking"],
    ["ioc-risk", "/cases/c1/ioc-risk"],
    ["known-unknowns", "/cases/c1/known-unknowns"],
    ["cockpit", "/cases/c1/cockpit"],
  ])("%s holds the request's tracked work while it derives", async (name, path) => {
    const app = await makeApp();
    const res = await request(app).get(path);
    expect(res.status).toBe(200);
    expect(pendingAtDerive.get(name)).toBeGreaterThanOrEqual(1);
  });
});
