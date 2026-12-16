import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { describe, expect, it, vi } from "vitest";
import { PlaybookControlStore } from "../../src/analysis/playbookControl.js";
import { PlaybookHuntStore } from "../../src/analysis/playbookHuntStore.js";
import { PlaybookStore } from "../../src/analysis/playbookStore.js";
import { HypothesisStore } from "../../src/analysis/hypothesisStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";
import { recommendNextActions } from "../../src/analysis/coach.js";
import type { AIProvider } from "../../src/providers/provider.js";
import { buildRuntimePipeline, createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";

// #3509: opening the Playbook panel used to load the whole case once more just to pick each task's
// hunt language, and the coach card loaded it again on every refresh. Both now read the case-open
// state the panels already share (routes/caseOpenState.ts): one load per case read revision. The
// answers must be the ones a fresh whole-case load gives. Under vitest the shared state is
// deep-frozen, so a write into it from either route fails these tests.

const noAi: AIProvider = {
  name: "mock",
  model: "m",
  async analyze() {
    throw new Error("no AI call expected");
  },
};

const finding = (id: string, status: "open" | "confirmed" = "open") => ({
  id,
  severity: "Critical" as const,
  title: `Loader ${id} on WS01`,
  description: "loader.exe",
  relatedIocs: [],
  relatedEventIds: [`e-${id}`],
  mitreTechniques: [],
  sourceScreenshots: [],
  firstSeen: "",
  lastUpdated: "",
  status,
});

const eventFor = (id: string, source: string, batch: string): ForensicEvent => ({
  id: `e-${id}`,
  timestamp: "2026-06-01T00:00:00Z",
  description: `loader ${id} ran`,
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [id],
  sourceScreenshots: [],
  asset: "WS01",
  sources: [source],
  importBatchId: batch,
});

/** A mixed case: CrowdStrike and Velociraptor findings, so hunt languages differ per task. */
function mixedState(): InvestigationState {
  const s = emptyState("c1");
  // c1's evidence (AWS CloudTrail) has no hunt language, so the plan answers with a note.
  s.findings.push(finding("f1"), finding("f2"), finding("v1"), finding("c1"));
  s.forensicTimeline.push(
    eventFor("f1", "CrowdStrike Falcon", "b1"),
    eventFor("f2", "CrowdStrike Falcon", "b2"),
    eventFor("v1", "Velociraptor", "b3"),
    eventFor("c1", "AWS CloudTrail", "b4"),
  );
  s.nextSteps.push({
    id: "ns1",
    priority: "high",
    action: "Pull Security.evtx",
    rationale: "r",
    pointer: "WS01",
  });
  s.iocs.push({
    id: "i1",
    type: "ip",
    value: "192.0.2.10",
  } as unknown as InvestigationState["iocs"][number]);
  return s;
}

async function makeApp(root?: string, { syncPlaybook = true } = {}) {
  const store = new CaseStore(root ?? (await mkdtemp(join(tmpdir(), "dfir-3509-"))));
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    provider: noAi,
    synthesisProvider: noAi,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, {
    pipeline,
    stateStore,
    playbookStore: new PlaybookStore(store),
    playbookHuntStore: new PlaybookHuntStore(store),
    playbookControlStore: new PlaybookControlStore(store),
    hypothesisStore: new HypothesisStore(store),
  });
  if (!root) {
    await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    await stateStore.save(mixedState());
    if (syncPlaybook) expect((await request(app).post("/cases/c1/playbook/sync")).status).toBe(200);
  }
  return { app, store, stateStore, pipeline };
}

const get = async (app: Parameters<typeof request>[0], path: string) => {
  const res = await request(app).get(`/cases/c1${path}`);
  expect(res.status, `${path}: ${res.text}`).toBe(200);
  return res.body;
};

describe("Playbook GET and coach read the shared case-open state (#3509)", () => {
  it("once the case is open, the playbook and coach reads cost no whole-case load", async () => {
    const { app, stateStore } = await makeApp();
    await get(app, "/hypotheses"); // a case-open panel: the shared state is now kept
    const loads = vi.spyOn(stateStore, "load");
    const playbook = await get(app, "/playbook");
    await get(app, "/coach/next-actions");
    await get(app, "/coach/next-action");
    expect(loads).not.toHaveBeenCalled();
    // The language plan really ran: the CrowdStrike tasks are not on the VQL path.
    expect(playbook.tasks.length).toBeGreaterThan(0);
    loads.mockRestore();
  });

  it("a cold case open shares one load between the playbook, the coach and a panel", async () => {
    const { app, stateStore } = await makeApp();
    await stateStore.patchStateMeta("c1", { touched: "1" }); // a fresh revision: nothing kept
    const loads = vi.spyOn(stateStore, "load");
    await Promise.all([get(app, "/playbook"), get(app, "/coach/next-actions"), get(app, "/hypotheses")]);
    expect(loads).toHaveBeenCalledTimes(1);
    loads.mockRestore();
  });

  it("a task status change and the re-read that follow load nothing, and show the change", async () => {
    const { app, stateStore } = await makeApp();
    await get(app, "/playbook");
    expect(JSON.stringify(await get(app, "/coach/next-actions"))).toMatch(/run-next-steps/);
    const loads = vi.spyOn(stateStore, "load");
    const patch = await request(app).patch("/cases/c1/playbook/next_step:ns1").send({ status: "done" });
    expect(patch.status).toBe(200);
    const after = await get(app, "/playbook");
    expect(after.tasks.find((t: { id: string }) => t.id === "next_step:ns1")).toMatchObject({
      status: "done",
    });
    const coach = await get(app, "/coach/next-actions");
    expect(JSON.stringify(coach)).not.toMatch(/run-next-steps/);
    expect(loads).not.toHaveBeenCalled();
    loads.mockRestore();
  });

  it("answers exactly what a fresh whole-case load gives", async () => {
    const { app, store, stateStore, pipeline } = await makeApp();
    await get(app, "/hypotheses");
    const shared = await get(app, "/playbook");
    const coach = await get(app, "/coach/next-actions");

    const fresh = await stateStore.load("c1");
    const tasks = await new PlaybookStore(store).load("c1");
    const plan = await pipeline.caseHunts.planPlaybook("c1", tasks); // its own load, as before #3509
    expect(plan.notes.length).toBeGreaterThan(0); // the plan is observable in the answer
    expect(shared.huntLanguageNotes).toEqual(plan.notes);
    expect(coach.recommendations).toEqual(
      JSON.parse(
        JSON.stringify(recommendNextActions(fresh, { pendingEnrichmentIocs: 0, playbookTasks: tasks })),
      ),
    );
    // A second app over the same files (its own cold cache) gives the same playbook answer.
    const other = await makeApp(store.casesRoot);
    expect(await get(other.app, "/playbook")).toEqual(shared);
  });

  it("a failed shared read still answers with the saved tasks, without the language plan", async () => {
    const { app, stateStore } = await makeApp();
    const ok = await get(app, "/playbook");
    expect(ok.huntLanguageNotes?.length).toBeGreaterThan(0);
    await stateStore.patchStateMeta("c1", { touched: "2" }); // a fresh revision: nothing kept
    const loads = vi.spyOn(stateStore, "load").mockRejectedValueOnce(new Error("disk gone"));
    const res = await get(app, "/playbook");
    expect(res.tasks.map((t: { id: string }) => t.id)).toEqual(ok.tasks.map((t: { id: string }) => t.id));
    expect(res.huntLanguageNotes).toBeUndefined();
    loads.mockRestore();
  });

  it("a state write moves the revision, so the next read sees the new evidence", async () => {
    const { app, stateStore } = await makeApp();
    await get(app, "/playbook");
    const before = await get(app, "/coach/next-actions");
    const s = await stateStore.load("c1");
    await stateStore.save({
      ...s,
      findings: s.findings.map((f) => ({ ...f, status: "confirmed" as const })),
    });
    const loads = vi.spyOn(stateStore, "load");
    const after = await get(app, "/coach/next-actions");
    expect(loads).toHaveBeenCalledTimes(1);
    expect(after).not.toEqual(before);
    loads.mockRestore();
  });
});

// #3664: a case that has never had a playbook saved derives it on the first read (#3494). That first
// build is a panel read, so it reads the case through the shared case-open copy too, instead of a
// whole-case load of its own, and it must not write into that (deep-frozen) copy.
describe("the playbook's first build reads the shared case-open copy (#3664)", () => {
  const shape = (tasks: { id: string; title: string; description: string; priority: string }[]) =>
    tasks.map(({ id, title, description, priority }) => ({ id, title, description, priority }));

  it("a first playbook read and a panel GET at one revision cost one whole-case load", async () => {
    const { app, stateStore } = await makeApp(undefined, { syncPlaybook: false });
    await stateStore.patchStateMeta("c1", { touched: "1" }); // a fresh revision: nothing kept
    const real = stateStore.load.bind(stateStore);
    const loaded: InvestigationState[] = [];
    const loads = vi.spyOn(stateStore, "load").mockImplementation(async (...args) => {
      const state = await real(...args);
      loaded.push(state);
      return state;
    });
    const [playbook] = await Promise.all([get(app, "/playbook"), get(app, "/hypotheses")]);
    expect(loads).toHaveBeenCalledTimes(1);
    expect(playbook.tasks.length).toBeGreaterThan(0); // the first build really ran
    expect(Object.isFrozen(loaded[0].forensicTimeline[0])).toBe(true); // over the frozen shared copy
    loads.mockRestore();
  });

  it("the first build gives the tasks a sync over its own load gives, and saves them", async () => {
    const first = await makeApp(undefined, { syncPlaybook: false });
    const read = await get(first.app, "/playbook");
    const synced = await makeApp();
    const viaSync = await get(synced.app, "/playbook");
    expect(shape(read.tasks)).toEqual(shape(viaSync.tasks));
    expect(await new PlaybookStore(first.store).loadStored("c1")).not.toBeNull(); // derived once, saved
  });
});
