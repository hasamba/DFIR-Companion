// #3479: the Host Scope view is kept once for the Scope panel GET and the Now cockpit GET, and any
// change to one of its inputs rebuilds it. All data synthetic.
import { describe, expect, it, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { HostScopeStore } from "../../src/analysis/hostScopeStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { AssetOverridesStore } from "../../src/analysis/assetOverrides.js";
import { ScopeStore } from "../../src/analysis/scope.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { VeloClientInventory } from "../../src/analysis/velociraptorClientStore.js";
import { forgetCaseKeyedState } from "../../src/storage/caseKeyedState.js";
import {
  HostScopeViewMemo,
  hostScopeViewKey,
  hostScopeViewMemoFor,
} from "../../src/routes/hostScopeViewMemo.js";

function ev(id: string, asset: string): ForensicEvent {
  return {
    id,
    timestamp: "2026-07-30T09:00:00.000Z",
    description: `Event ${id}`,
    severity: "High",
    asset,
    mitreTechniques: ["T1087"],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

describe("HostScopeViewMemo", () => {
  it("returns the kept view while the key holds", async () => {
    const memo = new HostScopeViewMemo<{ n: number }>();
    const build = vi.fn(async () => ({ n: 1 }));
    const key = async () => "k1";
    const first = await memo.read("c1", key, build);
    const second = await memo.read("c1", key, build);
    expect(build).toHaveBeenCalledTimes(1);
    expect(second).toBe(first);
    expect(Object.isFrozen(first)).toBe(true); // shared, so frozen under the test runner
  });

  it("rebuilds when the key changes or another case is read", async () => {
    const memo = new HostScopeViewMemo<number>();
    let k = "k1";
    const build = vi.fn(async () => 1);
    await memo.read("c1", async () => k, build);
    k = "k2";
    await memo.read("c1", async () => k, build);
    await memo.read("c2", async () => k, build);
    expect(build).toHaveBeenCalledTimes(3);
  });

  it("never caches without a revision", async () => {
    const memo = new HostScopeViewMemo<number>();
    const build = vi.fn(async () => 1);
    await memo.read("c1", async () => null, build);
    await memo.read("c1", async () => null, build);
    expect(build).toHaveBeenCalledTimes(2);
    expect(memo.size).toBe(0);
  });

  it("never caches when the key cannot be read", async () => {
    const memo = new HostScopeViewMemo<number>();
    const build = vi.fn(async () => 1);
    const broken = async (): Promise<string> => {
      throw new Error("unreadable");
    };
    expect(await memo.read("c1", broken, build)).toBe(1);
    expect(memo.size).toBe(0);
  });

  it("does not keep a build whose key moved while it ran", async () => {
    const memo = new HostScopeViewMemo<number>();
    let k = "k1";
    const build = vi.fn(async () => {
      k = "k2"; // a write lands during the build
      return 1;
    });
    await memo.read("c1", async () => k, build);
    expect(memo.size).toBe(0);
  });

  it("does not keep a build whose request was aborted", async () => {
    const memo = new HostScopeViewMemo<number>();
    const controller = new AbortController();
    const build = vi.fn(async () => {
      controller.abort();
      return 1;
    });
    await memo.read("c1", async () => "k1", build, controller.signal);
    expect(memo.size).toBe(0);
  });

  it("forget drops only that case's view", async () => {
    const memo = new HostScopeViewMemo<number>();
    await memo.read(
      "c1",
      async () => "k1",
      async () => 1,
    );
    memo.forget("c2");
    expect(memo.size).toBe(1);
    memo.forget("c1");
    expect(memo.size).toBe(0);
  });

  it("drops the view of a deleted case", async () => {
    const owner = {};
    const memo = hostScopeViewMemoFor<number>(owner);
    await memo.read(
      "c1",
      async () => "k1",
      async () => 1,
    );
    forgetCaseKeyedState("/tmp/any-root", "c1");
    expect(memo.size).toBe(0);
  });

  it("the key moves with each component and is null without a revision", () => {
    const base = {
      revision: "r1",
      superTimelineVersion: "v1",
      decisions: [],
      assetOverrides: { merges: {} },
      assetOverridesWrites: 0,
      fleet: { updatedAt: "", clients: [] },
    };
    const k = hostScopeViewKey(base);
    expect(hostScopeViewKey({ ...base, assetOverridesWrites: 2 })).not.toBe(k);
    expect(hostScopeViewKey({ ...base })).toBe(k);
    expect(hostScopeViewKey({ ...base, revision: "r2" })).not.toBe(k);
    expect(hostScopeViewKey({ ...base, superTimelineVersion: "v2" })).not.toBe(k);
    expect(hostScopeViewKey({ ...base, decisions: [{ host: "x" }] })).not.toBe(k);
    expect(hostScopeViewKey({ ...base, assetOverrides: { merges: { a: "b" } } })).not.toBe(k);
    expect(hostScopeViewKey({ ...base, fleet: { updatedAt: "t", clients: [] } })).not.toBe(k);
    expect(hostScopeViewKey({ ...base, revision: null })).toBeNull();
  });
});

describe("the shared Host Scope view over the routes", () => {
  async function makeApp() {
    const root = await mkdtemp(join(tmpdir(), "dfir-3479-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const stateStore = new StateStore(cases);
    const superTimelineStore = new SuperTimelineStore(cases);
    const assetOverridesStore = new AssetOverridesStore(cases);
    let inventory: VeloClientInventory = { updatedAt: "", clients: [] };
    const fleet = { load: async () => inventory };
    const app = createApp(cases, {
      stateStore,
      superTimelineStore,
      hostScopeStore: new HostScopeStore(cases),
      assetOverridesStore,
      velociraptorClientStore: fleet,
    });
    await stateStore.save({ ...emptyState("c1"), forensicTimeline: [ev("e1", "WKS-01")] });
    // Only the view build reads the scope window, so it counts builds. The first read of a fresh
    // case migrates its super-timeline (a write) before the view is keyed, so that first build is
    // kept and counts as build 1.
    const builds = vi.spyOn(ScopeStore.prototype, "load");
    expect((await request(app).get("/cases/c1/host-scope")).status).toBe(200);
    expect(builds).toHaveBeenCalledTimes(1);
    const setFleet = (next: VeloClientInventory) => {
      inventory = next;
    };
    return { app, stateStore, superTimelineStore, assetOverridesStore, setFleet, builds };
  }

  async function scopeGet(app: ReturnType<typeof createApp>) {
    const res = await request(app).get("/cases/c1/host-scope");
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    return res;
  }

  it("the panel GET and the cockpit GET share one build on an unchanged case", async () => {
    const { app, builds } = await makeApp();
    await scopeGet(app);
    expect((await request(app).get("/cases/c1/cockpit")).status).toBe(200);
    expect((await request(app).get("/cases/c1/cockpit")).status).toBe(200);
    await scopeGet(app);
    // The cockpit reads the time window for itself too (its story follows the scope), through its
    // own store — so count only the reads made by the store that did the view's first build.
    const viewStore = builds.mock.contexts[0];
    expect(builds.mock.contexts.filter((store) => store === viewStore)).toHaveLength(1);
    builds.mockRestore();
  });

  it("a decision is seen by the next panel GET and cockpit GET", async () => {
    const { app, builds } = await makeApp();
    await scopeGet(app);
    await request(app).get("/cases/c1/cockpit");
    const posted = await request(app)
      .post("/cases/c1/host-scope/wks-01")
      .send({ to: "out-of-scope", reason: "test machine" });
    expect(posted.status, JSON.stringify(posted.body)).toBe(200);
    const after = await scopeGet(app);
    const row = after.body.hosts.find((h: { name: string }) => h.name === "wks-01");
    expect(row.effectiveStatus).toBe("out-of-scope");
    const cockpit = await request(app).get("/cases/c1/cockpit");
    expect(cockpit.body.story.outOfScopeLeftOut).toEqual({ events: 1, hosts: 1 });
    builds.mockRestore();
  });

  it("an asset-override write rebuilds the view", async () => {
    const { app, assetOverridesStore, builds } = await makeApp();
    await scopeGet(app);
    await assetOverridesStore.rename("c1", "host:wks-01", "WKS-01-RENAMED");
    await scopeGet(app);
    expect(builds).toHaveBeenCalledTimes(2);
    builds.mockRestore();
  });

  it("a merge undone before the next read still rebuilds the view (same content, new writes)", async () => {
    const { app, assetOverridesStore, builds } = await makeApp();
    await scopeGet(app);
    await assetOverridesStore.rename("c1", "host:wks-01", "WKS-01-RENAMED");
    await assetOverridesStore.rename("c1", "host:wks-01", "");
    await scopeGet(app);
    expect(builds).toHaveBeenCalledTimes(2);
    builds.mockRestore();
  });

  it("a merge and undo that both land during a build never keep that build", async () => {
    const realLoad = ScopeStore.prototype.load;
    const { app, assetOverridesStore, builds } = await makeApp();
    builds.mockImplementationOnce(async function (this: ScopeStore, ...args) {
      const scope = await realLoad.apply(this, args);
      await assetOverridesStore.rename("c1", "host:wks-01", "WKS-01-RENAMED");
      await assetOverridesStore.rename("c1", "host:wks-01", "");
      return scope;
    });
    await assetOverridesStore.rename("c1", "host:wks-02", "WKS-02"); // force build 2 (the mocked one)
    await scopeGet(app);
    await scopeGet(app); // build 2 was not kept: build 3
    await scopeGet(app); // build 3 was kept
    expect(builds).toHaveBeenCalledTimes(3);
    builds.mockRestore();
  });

  it("a fleet inventory change rebuilds the view", async () => {
    const { app, setFleet, builds } = await makeApp();
    await scopeGet(app);
    setFleet({
      updatedAt: "2026-07-30T10:00:00.000Z",
      clients: [{ clientId: "C.0001", hostname: "WKS-01", fqdn: "wks-01.example" }],
    });
    await scopeGet(app);
    expect(builds).toHaveBeenCalledTimes(2);
    builds.mockRestore();
  });

  it("an import into the forensic state rebuilds the view and shows the new host", async () => {
    const { app, stateStore, builds } = await makeApp();
    await scopeGet(app);
    await stateStore.save({
      ...emptyState("c1"),
      forensicTimeline: [ev("e1", "WKS-01"), ev("e2", "WKS-02")],
    });
    const res = await scopeGet(app);
    expect(builds).toHaveBeenCalledTimes(2);
    expect(res.body.hosts.map((h: { name: string }) => h.name)).toContain("wks-02");
    builds.mockRestore();
  });

  it("a super-timeline append rebuilds the view", async () => {
    const { app, superTimelineStore, builds } = await makeApp();
    await scopeGet(app);
    await superTimelineStore.append("c1", [ev("s1", "SRV-09")]);
    const res = await scopeGet(app);
    expect(builds).toHaveBeenCalledTimes(2);
    expect(res.body.hosts.map((h: { name: string }) => h.name)).toContain("srv-09");
    builds.mockRestore();
  });
});
