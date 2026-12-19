// #3905: a hunt Velociraptor confirms no longer exists is marked "deleted" by the status poll and is
// never collected. Its Hunting Profile ledger row must leave "deployed" too, or it reads as pending
// for good.
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { VeloHuntStore, type VeloHuntJob } from "../../src/analysis/veloHuntStore.js";
import { HuntOutcomeStore } from "../../src/analysis/huntOutcomeStore.js";
import { recordDeploy } from "../../src/analysis/huntOutcomes.js";
import { createVeloHuntStatusTimers } from "../../src/composition/veloHuntStatusTimers.js";
import { veloServerClients } from "../helpers/serverClientsStub.js";
import type { AppOptions } from "../../src/composition/appOptions.js";

const JOB: VeloHuntJob = {
  bundleId: "b",
  bundleName: "B",
  artifacts: ["Windows.System.Pslist"],
  huntId: "H.GONE",
  launchedAt: "2026-11-08T00:00:00.000Z",
  waitMinutes: 10,
  collectAt: "2026-11-08T00:10:00.000Z",
  status: "running",
};

let root: string;
let store: CaseStore;
beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "velo-deleted-outcome-"));
  store = new CaseStore(root);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
});
afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

async function setup(huntOutcomeStore: HuntOutcomeStore) {
  const huntStore = new VeloHuntStore(store);
  await huntStore.upsert("c1", JOB);
  await huntOutcomeStore.save(
    "c1",
    recordDeploy([], { source: "bundle", title: "B", huntId: JOB.huntId, deployedAt: JOB.launchedAt }),
  );
  const options = {
    veloHuntStore: huntStore,
    huntOutcomeStore,
    serverClients: veloServerClients({ huntStatus: vi.fn(async () => null) }), // "hunt not found"
  } as unknown as AppOptions;
  const collects: string[] = [];
  const t = createVeloHuntStatusTimers({
    store,
    options,
    startVeloHuntCollect: (_c, h) => collects.push(h),
    isCollecting: () => false,
  });
  return { t, huntStore, collects };
}

describe("a hunt deleted in Velociraptor leaves the pending list (#3905)", () => {
  it("the poll that confirms the hunt is gone marks its ledger row cancelled, reason deleted", async () => {
    const outcomes = new HuntOutcomeStore(store);
    const { t, huntStore, collects } = await setup(outcomes);
    await t.pollVeloHuntStatus("c1", JOB.huntId);
    expect((await huntStore.get("c1", JOB.huntId))?.status).toBe("deleted");
    expect(collects).toEqual([]);
    const [row] = await outcomes.load("c1");
    expect(row).toMatchObject({ status: "cancelled", endedReason: "deleted" });
    expect(typeof row.endedAt).toBe("string");
  });

  it("a ledger write that fails does not break the poll", async () => {
    const outcomes = new HuntOutcomeStore(store);
    outcomes.update = () => Promise.reject(new Error("disk full"));
    const { t, huntStore } = await setup(outcomes);
    await expect(t.pollVeloHuntStatus("c1", JOB.huntId)).resolves.toBeUndefined();
    expect((await huntStore.get("c1", JOB.huntId))?.status).toBe("deleted");
  });
});
