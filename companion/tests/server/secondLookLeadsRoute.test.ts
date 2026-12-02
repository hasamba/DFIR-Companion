import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { SynthMetaStore } from "../../src/analysis/synthMeta.js";
import { PlaybookStore } from "../../src/analysis/playbookStore.js";
import { MockProvider } from "../../src/providers/provider.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { enableCaseAi } from "../helpers/enableCaseAi.js";

// #3212: a second-look collection lead — a request that matched nothing in the raw archive — can be
// tracked as a playbook task in one press. The task carries the request and the synthesis run that
// asked for it; pressing twice (or in two tabs at once) makes one task, and the lead shows as tracked.
// Synthetic data only.

const ev = (id: string, timestamp: string, description: string): ForensicEvent => ({
  id,
  timestamp,
  description,
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});

// One request the raw record answers (rsync → promotes, so the default run re-synthesises) and two
// with the same wording that it cannot answer, on different hosts — two distinct leads.
const DELTA = JSON.stringify({
  findings: [],
  iocs: [],
  mitreTechniques: [],
  forensicEvents: [],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "",
  summary: "s",
  evidenceRequests: [
    { keywords: ["rsync"], reason: "rows the prompt did not show" },
    { keywords: ["srumdb"], host: "wkstn-a", reason: "SRUM database for the workstation" },
    { keywords: ["srumdb"], host: "wkstn-b", reason: "SRUM database for the workstation" },
  ],
});

async function harness(opts: { playbookStore?: (store: CaseStore) => PlaybookStore } = {}) {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-sl-leads-")));
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  await enableCaseAi(store, "c1");
  const stateStore = new StateStore(store);
  const seeded = emptyState("c1");
  // Two events bracket the raw row: the sweep searches the case's active window, derived from them.
  seeded.forensicTimeline.push(
    ev("e1", "2026-05-20T09:00:00.000Z", "powershell -enc"),
    ev("e2", "2026-05-20T11:00:00.000Z", "net use"),
  );
  await stateStore.save(seeded);
  const superTimelineStore = new SuperTimelineStore(store);
  await superTimelineStore.append("c1", [
    ev("rawhit", "2026-05-20T10:00:00.000Z", "rsync -a /data nfs-01:/backup"),
  ]);
  const provider = new MockProvider("mock", DELTA);
  const synthMetaStore = new SynthMetaStore(store);
  const pipeline = buildRuntimePipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "A", mimeType: "image/webp" }),
  });
  const playbookStore = opts.playbookStore ? opts.playbookStore(store) : new PlaybookStore(store);
  const app = createApp(store, {
    pipeline,
    stateStore,
    aiConfigured: true,
    activityLogStore: new ActivityLogStore(store),
    superTimelineStore,
    synthMetaStore,
    playbookStore,
  });
  return { app, store, synthMetaStore, playbookStore };
}

/** Playbook tasks tracking a lead — synthesis also derives its own tasks into the same list. */
async function leadTasks(h: Awaited<ReturnType<typeof harness>>) {
  return (await h.playbookStore.load("c1")).filter((t) => t.collectionLead);
}

/** Synthesis A, then a default second look (promotes rsync → re-synthesis B). Returns A's stamp. */
async function seedSweep(h: Awaited<ReturnType<typeof harness>>): Promise<string> {
  expect((await request(h.app).post("/cases/c1/synthesize").send({})).status).toBe(200);
  const a = (await h.synthMetaStore.load("c1")).lastSynthesizedAt;
  await new Promise((r) => setTimeout(r, 5)); // B's stamp must be a different millisecond
  const run = await request(h.app).post("/cases/c1/second-look").send({});
  expect(run.status).toBe(200);
  expect(run.body.promoted).toBe(1);
  return a;
}

describe("GET /cases/:id/second-look/leads", () => {
  it("lists nothing before any second look ran", async () => {
    const h = await harness();
    const res = await request(h.app).get("/cases/c1/second-look/leads");
    expect(res.status).toBe(200);
    expect(res.body.leads).toEqual([]);
  });

  it("lists each lead of the last sweep, linked to the synthesis whose requests it searched", async () => {
    const h = await harness();
    const synthA = await seedSweep(h);
    const res = await request(h.app).get("/cases/c1/second-look/leads");
    expect(res.status).toBe(200);
    // The re-synthesis B ran AFTER the sweep; the leads came from A's requests.
    expect(res.body.synthesizedAt).toBe(synthA);
    expect(res.body.synthesizedAt).not.toBe((await h.synthMetaStore.load("c1")).lastSynthesizedAt);
    expect(res.body.leads).toHaveLength(2);
    expect(res.body.leads.map((l: { request: string }) => l.request)).toEqual([
      "SRUM database for the workstation",
      "SRUM database for the workstation",
    ]);
    expect(new Set(res.body.leads.map((l: { id: string }) => l.id)).size).toBe(2);
    // Same words, different hosts: the scope line tells them apart before either is pressed.
    const scopes = res.body.leads.map((l: { scope: string }) => l.scope).sort();
    expect(scopes[0]).toMatch(/^host wkstn-a · .*terms srumdb$/);
    expect(scopes[1]).toMatch(/^host wkstn-b · .*terms srumdb$/);
    expect(
      res.body.leads.every((l: { task: unknown; trackable: boolean }) => l.task === null && l.trackable),
    ).toBe(true);
  });

  it("answers 404 for a case that does not exist", async () => {
    const h = await harness();
    expect((await request(h.app).get("/cases/nope/second-look/leads")).status).toBe(404);
  });

  it("still lists the recorded leads when the Playbook cannot be read, with tracking off", async () => {
    let failLoads = false;
    const h = await harness({
      playbookStore: (store) =>
        new (class extends PlaybookStore {
          override async load(caseId: string) {
            if (failLoads) throw new Error("disk says no");
            return super.load(caseId);
          }
        })(store),
    });
    await seedSweep(h);
    failLoads = true;
    const res = await request(h.app).get("/cases/c1/second-look/leads");
    expect(res.status).toBe(200);
    expect(res.body.leads).toHaveLength(2);
    expect(res.body.leads.every((l: { trackable: boolean }) => !l.trackable)).toBe(true);
    expect(res.body.trackingError).toMatch(/Playbook could not be read/);
  });
});

describe("POST /cases/:id/second-look/leads/track", () => {
  it("creates one playbook task carrying the request and the run, and the lead then shows as tracked", async () => {
    const h = await harness();
    const synthA = await seedSweep(h);
    const list = (await request(h.app).get("/cases/c1/second-look/leads")).body;
    const lead = list.leads[0];

    const res = await request(h.app)
      .post("/cases/c1/second-look/leads/track")
      .send({ sweptAt: list.sweptAt, leadId: lead.id });
    expect(res.status).toBe(201);
    expect(res.body.created).toBe(true);
    expect(res.body.task.title).toBe("Collect: SRUM database for the workstation");
    expect(res.body.task.collectionLead).toMatchObject({
      kind: "second-look-lead",
      leadId: lead.id,
      request: "SRUM database for the workstation",
      synthesizedAt: synthA,
      sweptAt: list.sweptAt,
    });

    const tasks = await leadTasks(h);
    expect(tasks).toHaveLength(1);
    expect(tasks[0].source).toBe("custom");

    const after = (await request(h.app).get("/cases/c1/second-look/leads")).body;
    const tracked = after.leads.find((l: { id: string }) => l.id === lead.id);
    expect(tracked.task).toMatchObject({ id: tasks[0].id, shortId: tasks[0].shortId, status: "todo" });
    // The same words on the other host are a different lead, still untracked.
    expect(after.leads.find((l: { id: string }) => l.id !== lead.id).task).toBeNull();
  });

  it("is idempotent: a second press returns the same task and creates nothing", async () => {
    const h = await harness();
    await seedSweep(h);
    const list = (await request(h.app).get("/cases/c1/second-look/leads")).body;
    const body = { sweptAt: list.sweptAt, leadId: list.leads[0].id };
    const first = await request(h.app).post("/cases/c1/second-look/leads/track").send(body);
    const second = await request(h.app).post("/cases/c1/second-look/leads/track").send(body);
    expect(first.status).toBe(201);
    expect(second.status).toBe(200);
    expect(second.body.created).toBe(false);
    expect(second.body.task.id).toBe(first.body.task.id);
    expect(await leadTasks(h)).toHaveLength(1);
  });

  it("makes one task when two tabs press at the same moment", async () => {
    const h = await harness();
    await seedSweep(h);
    const list = (await request(h.app).get("/cases/c1/second-look/leads")).body;
    const body = { sweptAt: list.sweptAt, leadId: list.leads[0].id };
    const [a, b] = await Promise.all([
      request(h.app).post("/cases/c1/second-look/leads/track").send(body),
      request(h.app).post("/cases/c1/second-look/leads/track").send(body),
    ]);
    expect([a.status, b.status].sort()).toEqual([200, 201]);
    expect(a.body.task.id).toBe(b.body.task.id);
    expect(await leadTasks(h)).toHaveLength(1);
  });

  it("refuses a lead id the last sweep did not record, and writes nothing", async () => {
    const h = await harness();
    await seedSweep(h);
    const list = (await request(h.app).get("/cases/c1/second-look/leads")).body;
    const res = await request(h.app)
      .post("/cases/c1/second-look/leads/track")
      .send({ sweptAt: list.sweptAt, leadId: "0000000000000000" });
    expect(res.status).toBe(409);
    expect(await leadTasks(h)).toHaveLength(0);
  });

  it("refuses a press from a tab showing an older sweep", async () => {
    const h = await harness();
    await seedSweep(h);
    const list = (await request(h.app).get("/cases/c1/second-look/leads")).body;
    const res = await request(h.app)
      .post("/cases/c1/second-look/leads/track")
      .send({ sweptAt: "2000-01-01T00:00:00.000Z", leadId: list.leads[0].id });
    expect(res.status).toBe(409);
    expect(res.body.error).toMatch(/second look ran again|refresh/i);
    expect(await leadTasks(h)).toHaveLength(0);
  });

  it("answers 400 to a body without a lead id", async () => {
    const h = await harness();
    expect((await request(h.app).post("/cases/c1/second-look/leads/track").send({})).status).toBe(400);
  });

  it("is refused on a closed case", async () => {
    const h = await harness();
    await seedSweep(h);
    const list = (await request(h.app).get("/cases/c1/second-look/leads")).body;
    await h.store.setCaseStatus("c1", "closed");
    const res = await request(h.app)
      .post("/cases/c1/second-look/leads/track")
      .send({ sweptAt: list.sweptAt, leadId: list.leads[0].id });
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(await leadTasks(h)).toHaveLength(0);
  });

  it("refuses a press that waited on the Playbook while the case was closed", async () => {
    let closeFirst: (() => Promise<unknown>) | null = null;
    const h = await harness({
      playbookStore: (store) =>
        new (class extends PlaybookStore {
          override async addUnlessPresent(...args: Parameters<PlaybookStore["addUnlessPresent"]>) {
            if (closeFirst) await closeFirst(); // the case closes while this press is queued
            return super.addUnlessPresent(...args);
          }
        })(store),
    });
    await seedSweep(h);
    const list = (await request(h.app).get("/cases/c1/second-look/leads")).body;
    closeFirst = () => h.store.setCaseStatus("c1", "closed");
    const res = await request(h.app)
      .post("/cases/c1/second-look/leads/track")
      .send({ sweptAt: list.sweptAt, leadId: list.leads[0].id });
    expect(res.status).toBe(423);
    expect(await leadTasks(h)).toHaveLength(0);
  });

  it("refuses a press that waited on the Playbook while a new sweep replaced the list", async () => {
    let replaceFirst: (() => Promise<unknown>) | null = null;
    const h = await harness({
      playbookStore: (store) =>
        new (class extends PlaybookStore {
          override async addUnlessPresent(...args: Parameters<PlaybookStore["addUnlessPresent"]>) {
            if (replaceFirst) await replaceFirst();
            return super.addUnlessPresent(...args);
          }
        })(store),
    });
    await seedSweep(h);
    const list = (await request(h.app).get("/cases/c1/second-look/leads")).body;
    replaceFirst = () => h.synthMetaStore.recordSecondLook("c1", null);
    const res = await request(h.app)
      .post("/cases/c1/second-look/leads/track")
      .send({ sweptAt: list.sweptAt, leadId: list.leads[0].id });
    expect(res.status).toBe(409);
    expect(await leadTasks(h)).toHaveLength(0);
  });

  it("does not let the generic playbook route forge a collection-lead attribution", async () => {
    const h = await harness();
    const res = await request(h.app)
      .post("/cases/c1/playbook")
      .send({
        title: "t",
        collectionLead: {
          kind: "second-look-lead",
          leadId: "x",
          request: "r",
          sweptAt: "",
          synthesizedAt: "",
        },
      });
    expect(res.status).toBe(201);
    expect((await h.playbookStore.load("c1")).find((t) => t.title === "t")?.collectionLead).toBeUndefined();
  });
});
