import { describe, it, expect, vi } from "vitest";
import { mkdtemp, readFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { PlaybookStore } from "../../src/analysis/playbookStore.js";
import { emptyState, type InvestigationState } from "../../src/analysis/stateTypes.js";

// #3494 part 2: reading the playbook must not rebuild it. Opening the panel (GET /playbook), the
// coach card (GET /coach/next-action[s]) and the re-read after a task status change all read the
// stored playbook. A rebuild — a whole-case load plus a derive — happens only after synthesis or
// when the analyst asks for it (POST /playbook/sync, the template toggle, the explicit pushes). The
// one exception: a case that has never had a playbook saved derives once, so an older case does not
// suddenly show an empty playbook.

const NS1 = {
  id: "ns1",
  priority: "high" as const,
  action: "Pull 4624/4672",
  rationale: "r",
  pointer: "WS-01",
};
const NS2 = {
  id: "ns2",
  priority: "medium" as const,
  action: "Image WS-02",
  rationale: "r",
  pointer: "WS-02",
};
const EVENT = {
  id: "e1",
  timestamp: "2026-06-01T00:00:00Z",
  description: "d",
  severity: "High" as const,
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "WS-01",
  sources: ["EVTX"],
};

async function makeApp(onReady?: (sync: (caseId: string) => void) => void) {
  const root = await mkdtemp(join(tmpdir(), "dfir-pb-read-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const playbookStore = new PlaybookStore(store);
  const pushes: string[] = [];
  const app = createApp(store, {
    stateStore,
    playbookStore,
    onPlaybook: (caseId) => pushes.push(caseId),
    ...(onReady ? { onPlaybookSyncReady: onReady } : {}),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const seed = (over: Partial<InvestigationState>) => stateStore.save({ ...emptyState("c1"), ...over });
  const playbookFile = join(store.stateDir("c1"), "playbook.json");
  const loads = vi.spyOn(stateStore, "load");
  return { app, stateStore, playbookStore, seed, playbookFile, loads, pushes };
}

const ids = (body: { tasks: { id: string }[] }) => body.tasks.map((t) => t.id);
const exists = (p: string) =>
  stat(p).then(
    () => true,
    () => false,
  );

describe("GET /playbook reads the stored playbook (#3494)", () => {
  it("does not re-derive when the case state changes — only Sync from analysis does", async () => {
    const { app, seed, loads } = await makeApp();
    await seed({ nextSteps: [NS1] });
    expect(ids((await request(app).get("/cases/c1/playbook")).body)).toEqual(["next_step:ns1"]);

    await seed({ nextSteps: [NS1, NS2] });
    loads.mockClear();
    const again = await request(app).get("/cases/c1/playbook");
    expect(again.status).toBe(200);
    expect(ids(again.body)).toEqual(["next_step:ns1"]);
    expect(loads).not.toHaveBeenCalled();

    const sync = await request(app).post("/cases/c1/playbook/sync");
    expect(ids(sync.body)).toEqual(["next_step:ns1", "next_step:ns2"]);
    expect(ids((await request(app).get("/cases/c1/playbook")).body)).toEqual([
      "next_step:ns1",
      "next_step:ns2",
    ]);
  });

  it("a status change and the re-read that follows do not load the whole case", async () => {
    const { app, seed, loads } = await makeApp();
    await seed({ nextSteps: [NS1] });
    await request(app).get("/cases/c1/playbook");
    loads.mockClear();
    const patch = await request(app).patch("/cases/c1/playbook/next_step:ns1").send({ status: "done" });
    expect(patch.status).toBe(200);
    const res = await request(app).get("/cases/c1/playbook");
    expect(res.body.tasks[0]).toMatchObject({ status: "done" });
    expect(loads).not.toHaveBeenCalled();
  });

  it("a case with no stored playbook derives once, saves it, and is not derived again", async () => {
    const { app, seed, loads, playbookFile } = await makeApp();
    await seed({ nextSteps: [NS1] });
    expect(await exists(playbookFile)).toBe(false);
    loads.mockClear();
    expect(ids((await request(app).get("/cases/c1/playbook")).body)).toEqual(["next_step:ns1"]);
    expect(loads).toHaveBeenCalledTimes(1);
    expect(await exists(playbookFile)).toBe(true);
  });

  it("a case whose derive is genuinely empty saves an empty playbook, so later reads do not derive", async () => {
    const { app, seed, loads, playbookFile } = await makeApp();
    await seed({ forensicTimeline: [EVENT] }); // evidence, but nothing the playbook derives from
    loads.mockClear();
    expect(ids((await request(app).get("/cases/c1/playbook")).body)).toEqual([]);
    expect(loads).toHaveBeenCalledTimes(1);
    expect(JSON.parse(await readFile(playbookFile, "utf8"))).toEqual([]);
    loads.mockClear();
    await request(app).get("/cases/c1/playbook");
    expect(loads).not.toHaveBeenCalled();
  });

  it("a brand-new case with no evidence writes nothing, so it still derives once evidence lands", async () => {
    const { app, seed, playbookFile } = await makeApp();
    expect(ids((await request(app).get("/cases/c1/playbook")).body)).toEqual([]);
    expect(await exists(playbookFile)).toBe(false);
    await seed({ nextSteps: [NS1] });
    expect(ids((await request(app).get("/cases/c1/playbook")).body)).toEqual(["next_step:ns1"]);
  });

  it("an unknown case is a 404 and loads nothing", async () => {
    const { app, loads } = await makeApp();
    loads.mockClear();
    expect((await request(app).get("/cases/nope/playbook")).status).toBe(404);
    expect(loads).not.toHaveBeenCalled();
  });

  it("concurrent first reads (panel + coach at case open) share one derive", async () => {
    const { app, seed, loads } = await makeApp();
    await seed({ nextSteps: [NS1] });
    loads.mockClear();
    const [a, b] = await Promise.all([
      request(app).get("/cases/c1/playbook"),
      request(app).get("/cases/c1/playbook"),
    ]);
    expect(ids(a.body)).toEqual(["next_step:ns1"]);
    expect(ids(b.body)).toEqual(["next_step:ns1"]);
    expect(loads).toHaveBeenCalledTimes(1);
  });
});

describe("coach next-actions reads the stored playbook (#3494)", () => {
  it("does not re-derive the playbook: one whole-case load (its own), not two", async () => {
    const { app, seed, loads } = await makeApp();
    await seed({ nextSteps: [NS1], forensicTimeline: [EVENT] });
    await request(app).get("/cases/c1/playbook");
    await seed({ nextSteps: [NS1, NS2], forensicTimeline: [EVENT] });
    loads.mockClear();
    expect((await request(app).get("/cases/c1/coach/next-actions")).status).toBe(200);
    expect(loads).toHaveBeenCalledTimes(1);
    expect(ids((await request(app).get("/cases/c1/playbook")).body)).toEqual(["next_step:ns1"]);
  });
});

describe("the after-synthesis rebuild hand-off (#3494)", () => {
  it("createApp hands back a sync that rebuilds the playbook and pushes the change", async () => {
    let afterSynthesis: ((caseId: string) => void) | undefined;
    const { app, seed, pushes } = await makeApp((fn) => {
      afterSynthesis = fn;
    });
    await seed({ nextSteps: [NS1] });
    await request(app).get("/cases/c1/playbook");
    await seed({ nextSteps: [NS1, NS2] });
    expect(afterSynthesis).toBeTypeOf("function");
    pushes.length = 0;
    afterSynthesis!("c1");
    await vi.waitFor(() => expect(pushes).toEqual(["c1"]));
    expect(ids((await request(app).get("/cases/c1/playbook")).body)).toEqual([
      "next_step:ns1",
      "next_step:ns2",
    ]);
  });
});
