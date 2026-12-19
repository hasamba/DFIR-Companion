// #3887: the fixed-delay auto-collect timer is in memory only. A restart (or a reconnect, or a case
// reopen) must re-arm it from the job's persisted `collectAt`, so a hunt still RUNNING on
// Velociraptor is collected at the time its card shows — not only once the hunt expires.
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { CaseKeyedMap } from "../../src/storage/caseKeyedState.js";
import { VeloHuntStore, type VeloHuntJob } from "../../src/analysis/veloHuntStore.js";
import { createVeloHuntStatusTimers } from "../../src/composition/veloHuntStatusTimers.js";
import { veloServerClients } from "../helpers/serverClientsStub.js";
import type { AppOptions } from "../../src/composition/appOptions.js";

const NOW = Date.parse("2026-11-08T12:00:00.000Z");
const MIN = 60_000;

function job(huntId: string, collectAtMs: number, extra: Partial<VeloHuntJob> = {}): VeloHuntJob {
  return {
    bundleId: "b",
    bundleName: "B",
    artifacts: ["Windows.System.Pslist"],
    huntId,
    launchedAt: new Date(NOW - 30 * MIN).toISOString(),
    waitMinutes: 10,
    collectAt: new Date(collectAtMs).toISOString(),
    status: "running",
    ...extra,
  };
}

let root: string;
let store: CaseStore;
let huntStore: VeloHuntStore;
beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "velo-collectat-"));
  store = new CaseStore(root);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  huntStore = new VeloHuntStore(store);
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: NOW });
});
afterEach(async () => {
  vi.useRealTimers();
  await rm(root, { recursive: true, force: true });
});

function timers() {
  const collects: string[] = [];
  const collectTimers = new CaseKeyedMap<NodeJS.Timeout>(() => store.casesRoot, clearTimeout);
  const options = {
    veloHuntStore: huntStore,
    serverClients: veloServerClients({ huntStatus: vi.fn(async () => ({ state: "RUNNING" })) }),
  } as unknown as AppOptions;
  const t = createVeloHuntStatusTimers({
    store,
    options,
    startVeloHuntCollect: (_c, h) => collects.push(h),
    isCollecting: () => false,
    collectTimers,
  });
  return { t, collects, collectTimers };
}

describe("restart resume re-arms the fixed-delay collect from collectAt (#3887)", () => {
  it("collects a still-running hunt whose collectAt passed while the server was down", async () => {
    await huntStore.upsert("c1", job("H.1", NOW - MIN));
    const { t, collects } = timers();
    await t.resumeVeloHuntStatusPolls({ startup: true });
    await vi.advanceTimersByTimeAsync(0);
    expect(collects).toEqual(["H.1"]);
    t.stopVeloHuntStatusPollsForCase("c1");
  });

  it("collects at collectAt, not before", async () => {
    await huntStore.upsert("c1", job("H.2", NOW + 10 * MIN));
    const { t, collects } = timers();
    await t.resumeVeloHuntStatusPolls({ startup: true });
    t.stopVeloHuntStatusPollsForCase("c1"); // the RUNNING status poll is not under test here
    await vi.advanceTimersByTimeAsync(9 * MIN);
    expect(collects).toEqual([]);
    await vi.advanceTimersByTimeAsync(MIN);
    expect(collects).toEqual(["H.2"]);
  });

  it("arms nothing for a cancelled or imported hunt", async () => {
    await huntStore.upsert("c1", job("H.3", NOW - MIN, { status: "cancelled" }));
    await huntStore.upsert("c1", job("H.4", NOW - MIN, { status: "imported" }));
    const { t, collects, collectTimers } = timers();
    await t.resumeVeloHuntStatusPolls({ startup: true });
    await vi.advanceTimersByTimeAsync(0);
    expect(collects).toEqual([]);
    expect(collectTimers.get("c1", "H.3")).toBeUndefined();
    expect(collectTimers.get("c1", "H.4")).toBeUndefined();
  });

  it("arms nothing for a closed case", async () => {
    await huntStore.upsert("c1", job("H.5", NOW - MIN));
    await store.setCaseStatus("c1", "closed");
    const { t, collects } = timers();
    await t.resumeVeloHuntStatusPolls({ startup: true });
    await vi.advanceTimersByTimeAsync(0);
    expect(collects).toEqual([]);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("arms nothing when collectAt does not parse", async () => {
    await huntStore.upsert("c1", { ...job("H.6", NOW), collectAt: "not-a-date" });
    const { t, collectTimers } = timers();
    await t.resumeVeloHuntStatusPolls({ startup: true });
    expect(collectTimers.get("c1", "H.6")).toBeUndefined();
    t.stopVeloHuntStatusPollsForCase("c1");
  });

  it("a second resume (reconnect) replaces the timer — one collect, not two", async () => {
    await huntStore.upsert("c1", job("H.7", NOW + 5 * MIN));
    const { t, collects } = timers();
    await t.resumeVeloHuntStatusPolls({ startup: true });
    await t.resumeVeloHuntStatusPolls();
    t.stopVeloHuntStatusPollsForCase("c1");
    await vi.advanceTimersByTimeAsync(6 * MIN);
    expect(collects).toEqual(["H.7"]);
  });

  it("re-arms the collect when a closed case is reopened", async () => {
    await huntStore.upsert("c1", job("H.8", NOW - MIN));
    await store.setCaseStatus("c1", "closed");
    const { t, collects } = timers();
    await t.resumeVeloHuntStatusPolls({ startup: true });
    await store.setCaseStatus("c1", "open");
    await t.resumeVeloHuntStatusPollsForCase("c1");
    await vi.advanceTimersByTimeAsync(0);
    expect(collects).toEqual(["H.8"]);
    t.stopVeloHuntStatusPollsForCase("c1");
  });
});
