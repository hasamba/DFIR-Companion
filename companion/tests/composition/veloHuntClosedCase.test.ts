import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { VeloHuntStore, type VeloHuntJob } from "../../src/analysis/veloHuntStore.js";
import { createHuntCollectAdmission } from "../../src/composition/veloHuntAdmission.js";
import { createVeloHuntStatusTimers } from "../../src/composition/veloHuntStatusTimers.js";
import { veloServerClients } from "../helpers/serverClientsStub.js";
import type { AppOptions } from "../../src/composition/appOptions.js";
import request from "supertest";
import { createApp } from "../../src/server.js";
import { getServerLogger } from "../../src/logging/serverLogger.js";
import { pollFor } from "../helpers/poll.js";

// #3777: a hunt launched before the case was closed must not be collected (imported) into the closed
// case — not by the status poll, the fixed-delay timer, nor the restart resume. It is held, and
// collected once the case is reopened.

const JOB: VeloHuntJob = {
  bundleId: "b",
  bundleName: "B",
  artifacts: ["Windows.System.Pslist"],
  huntId: "H.1",
  launchedAt: "2026-11-08T00:00:00.000Z",
  waitMinutes: 10,
  collectAt: "2026-11-08T00:10:00.000Z",
  status: "running",
};

let root: string;
let store: CaseStore;
beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "velo-closed-"));
  store = new CaseStore(root);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
});
afterEach(async () => {
  vi.useRealTimers();
  await rm(root, { recursive: true, force: true });
});

describe("hunt collect admission on a closed case (#3777)", () => {
  function admission() {
    const logs: string[] = [];
    const rearm = vi.fn();
    const admit = createHuntCollectAdmission(store, (m) => logs.push(m), rearm);
    return { admit, logs, rearm };
  }

  it("holds the collect, logs why and does not re-arm a poll", async () => {
    await store.setCaseStatus("c1", "closed");
    const { admit, logs, rearm } = admission();
    const collect = vi.fn(async () => {});
    await admit("c1", "H.1", collect);
    expect(collect).not.toHaveBeenCalled();
    expect(rearm).not.toHaveBeenCalled();
    expect(logs.join("\n")).toMatch(/hunt H\.1 held: .*closed/);
  });

  it("still collects an open case once", async () => {
    const { admit } = admission();
    const collect = vi.fn(async () => {});
    await admit("c1", "H.1", collect);
    expect(collect).toHaveBeenCalledTimes(1);
  });

  it("still skips an archived case", async () => {
    await store.setCaseStatus("c1", "closed");
    await store.archiveCaseFolder("c1", "archived", true);
    const { admit, logs, rearm } = admission();
    const collect = vi.fn(async () => {});
    await admit("c1", "H.1", collect);
    expect(collect).not.toHaveBeenCalled();
    expect(rearm).not.toHaveBeenCalled();
    expect(logs.join("\n")).toMatch(/skipped: .*archived/);
  });
});

describe("hunt status poll on a closed case (#3777)", () => {
  function timers(huntStore: VeloHuntStore, huntStatus = vi.fn(async () => ({ state: "STOPPED" }))) {
    const collects: string[] = [];
    const options = {
      veloHuntStore: huntStore,
      serverClients: veloServerClients({ huntStatus }),
    } as unknown as AppOptions;
    const t = createVeloHuntStatusTimers({
      store,
      options,
      startVeloHuntCollect: (_c, h) => collects.push(h),
      isCollecting: () => false,
    });
    return { t, collects, huntStatus };
  }

  it("a tick asks Velociraptor nothing, writes nothing and starts no collect", async () => {
    const huntStore = new VeloHuntStore(store);
    await huntStore.upsert("c1", JOB);
    await store.setCaseStatus("c1", "closed");
    const { t, collects, huntStatus } = timers(huntStore);
    await t.pollVeloHuntStatus("c1", JOB.huntId);
    expect(huntStatus).not.toHaveBeenCalled();
    expect(collects).toEqual([]);
    expect(await huntStore.get("c1", JOB.huntId)).toEqual(JOB);
  });

  it("an open case still collects a stopped hunt", async () => {
    const huntStore = new VeloHuntStore(store);
    await huntStore.upsert("c1", JOB);
    const { t, collects } = timers(huntStore);
    await t.pollVeloHuntStatus("c1", JOB.huntId);
    expect(collects).toEqual([JOB.huntId]);
  });

  it("resume arms no poll for a closed case, and the per-case resume re-arms it after reopen", async () => {
    const huntStore = new VeloHuntStore(store);
    await huntStore.upsert("c1", JOB);
    await store.setCaseStatus("c1", "closed");
    const { t } = timers(huntStore);
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    await t.resumeVeloHuntStatusPolls();
    expect(vi.getTimerCount()).toBe(0);
    await t.resumeVeloHuntStatusPollsForCase("c1"); // still closed: nothing armed
    expect(vi.getTimerCount()).toBe(0);
    await store.setCaseStatus("c1", "open");
    await t.resumeVeloHuntStatusPollsForCase("c1");
    expect(vi.getTimerCount()).toBe(1);
    t.stopVeloHuntStatusPollsForCase("c1");
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe("reopening a case re-arms its hunt polls (#3777)", () => {
  it("PATCH status open resumes polling the running hunt that was held while closed", async () => {
    const huntStore = new VeloHuntStore(store);
    await huntStore.upsert("c1", JOB);
    const huntStatus = vi.fn(async () => ({ state: "RUNNING" }));
    const app = createApp(store, {
      veloHuntStore: huntStore,
      serverClients: veloServerClients({ huntStatus }),
    });
    const info = vi.spyOn(getServerLogger(), "info");
    try {
      expect((await request(app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
      expect((await request(app).patch("/cases/c1/status").send({ status: "open" })).status).toBe(200);
      await pollFor(
        "the reopen to re-arm the hunt poll",
        async () =>
          info.mock.calls.some(([m]) => /case c1 reopened — resumed polling 1 hunt/.test(String(m))) || null,
      );
    } finally {
      info.mockRestore();
    }
  });
});
