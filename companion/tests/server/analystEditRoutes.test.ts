import { describe, it, expect, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { mergeAnalystText } from "../../src/analysis/analystEdits.js";
import { mergeKeyQuestions } from "../../src/analysis/timeline/watsonQuestions.js";

// #3215: the analyst edits the Attack Path, the narrative and key-question answers; synthesis keeps them.

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-analyst-edits-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, {
    pipeline,
    stateStore,
    activityLogStore: new ActivityLogStore(store),
    aiConfigured: false,
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const s = await stateStore.load("c1");
  await stateStore.save({
    ...s,
    attackerPath: "AI path",
    keyQuestions: [
      { id: "q1", question: "Initial access?", status: "partial", answer: "AI answer", pointer: "f1" },
    ],
  });
  return { app, stateStore };
}

/** Pretend a synthesis ran and wrote different text for every section. */
async function synthesize(stateStore: StateStore) {
  const s = await stateStore.load("c1");
  await stateStore.save({
    ...s,
    ...mergeAnalystText(s, { attackerPath: "AI path v2", narrativeTimeline: "AI story v2" }),
    keyQuestions: mergeKeyQuestions(
      s.keyQuestions,
      [{ id: "q1", question: "Initial access?", status: "answered", answer: "AI answer v2", pointer: "f2" }],
      (c) => c,
    ),
  });
}

describe("PUT /cases/:id/attack-path", () => {
  it("saves the analyst text, marks it and logs it", async () => {
    const { app, stateStore } = await makeApp();
    const res = await request(app).put("/cases/c1/attack-path").send({ attackerPath: "My path" });
    expect(res.status).toBe(200);
    expect(res.body.attackerPath).toBe("My path");
    expect(res.body.analystEdit).toMatchObject({ editedBy: "analyst" });
    const s = await stateStore.load("c1");
    expect(s.attackerPath).toBe("My path");
    expect(s.analystEdits?.attackerPath?.editedAt).toMatch(/^\d{4}-/);
    const log = await request(app).get("/cases/c1/activity-log");
    expect(JSON.stringify(log.body)).toContain("analyst edited the Attack Path");
  });

  it("400s a bad body and 409s a save from text that moved on", async () => {
    const { app } = await makeApp();
    expect((await request(app).put("/cases/c1/attack-path").send({})).status).toBe(400);
    expect((await request(app).put("/cases/c1/attack-path").send({ attackerPath: 3 })).status).toBe(400);
    const stale = await request(app)
      .put("/cases/c1/attack-path")
      .send({ attackerPath: "x", baseText: "older" });
    expect(stale.status).toBe(409);
    const ok = await request(app)
      .put("/cases/c1/attack-path")
      .send({ attackerPath: "x", baseText: "AI path" });
    expect(ok.status).toBe(200);
  });
});

describe("synthesis keeps the edit; accept / keep mine", () => {
  it("keeps the analyst Attack Path and lets the analyst accept the AI version shown", async () => {
    const { app, stateStore } = await makeApp();
    await request(app).put("/cases/c1/attack-path").send({ attackerPath: "My path" });
    await synthesize(stateStore);
    const s = await stateStore.load("c1");
    expect(s.attackerPath).toBe("My path");
    expect(s.analystEdits?.attackerPath?.aiVersion).toBe("AI path v2");

    const wrong = await request(app)
      .post("/cases/c1/analyst-edits/attack-path/accept-ai")
      .send({ aiVersion: "v1" });
    expect(wrong.status).toBe(409);
    const res = await request(app)
      .post("/cases/c1/analyst-edits/attack-path/accept-ai")
      .send({ aiVersion: "AI path v2" });
    expect(res.status).toBe(200);
    const after = await stateStore.load("c1");
    expect(after.attackerPath).toBe("AI path v2");
    expect(after.analystEdits?.attackerPath).toBeUndefined();
  });

  it("keep mine on the narrative discards the AI version", async () => {
    const { app, stateStore } = await makeApp();
    await request(app).put("/cases/c1/narrative").send({ narrativeTimeline: "My story" });
    await synthesize(stateStore);
    const res = await request(app)
      .post("/cases/c1/analyst-edits/narrative/keep-mine")
      .send({ aiVersion: "AI story v2" });
    expect(res.status).toBe(200);
    const s = await stateStore.load("c1");
    expect(s.narrativeTimeline).toBe("My story");
    expect(s.analystEdits?.narrativeTimeline?.aiVersion).toBeUndefined();
    expect(s.analystEdits?.narrativeTimeline?.editedBy).toBe("analyst");
  });

  it("404s an unknown section or decision", async () => {
    const { app } = await makeApp();
    expect(
      (await request(app).post("/cases/c1/analyst-edits/summary/accept-ai").send({ aiVersion: "x" })).status,
    ).toBe(404);
    expect(
      (await request(app).post("/cases/c1/analyst-edits/narrative/merge").send({ aiVersion: "x" })).status,
    ).toBe(404);
  });
});

describe("key-question answers", () => {
  it("saves the answer, keeps it across synthesis, then accepts the AI answer", async () => {
    const { app, stateStore } = await makeApp();
    const res = await request(app)
      .put("/cases/c1/questions/q1/answer")
      .send({ answer: "VPN", status: "answered" });
    expect(res.status).toBe(200);
    expect(res.body.question).toMatchObject({
      answer: "VPN",
      status: "answered",
      analystEdit: { editedBy: "analyst" },
    });

    await synthesize(stateStore);
    const q = (await stateStore.load("c1")).keyQuestions[0];
    expect(q.answer).toBe("VPN");
    expect(q.analystEdit?.aiVersion).toMatchObject({ status: "answered", answer: "AI answer v2" });

    const acc = await request(app)
      .post("/cases/c1/questions/q1/accept-ai")
      .send({ aiStatus: "answered", aiAnswer: "AI answer v2" });
    expect(acc.status).toBe(200);
    const after = (await stateStore.load("c1")).keyQuestions[0];
    expect(after).toMatchObject({ answer: "AI answer v2", pointer: "f2" });
    expect(after.analystEdit).toBeUndefined();
    const log = await request(app).get("/cases/c1/activity-log");
    expect(JSON.stringify(log.body)).toContain("key question q1 with the AI version");
  });

  it("validates the body and 404s an unknown question", async () => {
    const { app } = await makeApp();
    expect((await request(app).put("/cases/c1/questions/q1/answer").send({ answer: 1 })).status).toBe(400);
    expect(
      (await request(app).put("/cases/c1/questions/q1/answer").send({ answer: "x", status: "maybe" })).status,
    ).toBe(400);
    expect((await request(app).put("/cases/c1/questions/q9/answer").send({ answer: "x" })).status).toBe(404);
    expect(
      (
        await request(app)
          .post("/cases/c1/questions/q1/keep-mine")
          .send({ aiStatus: "answered", aiAnswer: "x" })
      ).status,
    ).toBe(409);
  });
});

// #3547: an edit reads and saves the overview only. The forensic rows and the IOCs come back exactly
// as they were, and neither a whole-case load nor a whole-case save runs.
describe("analyst edits leave the rest of the case untouched (#3547)", () => {
  it("every edit route keeps forensic rows and IOCs and skips the whole-case read and write", async () => {
    const { app, stateStore } = await makeApp();
    const s = await stateStore.load("c1");
    const ev = (id: string) => ({
      id,
      timestamp: "2026-01-01T00:00:00Z",
      description: `row ${id}`,
      severity: "High" as const,
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
    });
    await stateStore.save({
      ...s,
      forensicTimeline: [ev("e1"), ev("e2")],
      iocs: [{ id: "i1", type: "ip", value: "198.51.100.7", firstSeen: "2026-01-01T00:00:00Z" }],
    });
    const before = await stateStore.load("c1");
    const load = vi.spyOn(stateStore, "load");
    const save = vi.spyOn(stateStore, "save");
    for (const [path, body] of [
      ["/attack-path", { attackerPath: "My path" }],
      ["/narrative", { narrativeTimeline: "My story" }],
      ["/questions/q1/answer", { answer: "My answer", status: "answered" }],
    ] as const) {
      const res = await request(app).put(`/cases/c1${path}`).send(body);
      expect(res.status, `${path}: ${res.text}`).toBe(200);
    }
    expect(load).not.toHaveBeenCalled();
    expect(save).not.toHaveBeenCalled();
    load.mockRestore();
    save.mockRestore();
    const after = await stateStore.load("c1");
    expect(after.forensicTimeline).toEqual(before.forensicTimeline);
    expect(after.iocs).toEqual(before.iocs);
    expect(after.attackerPath).toBe("My path");
    expect(after.narrativeTimeline).toBe("My story");
    expect(after.keyQuestions[0].answer).toBe("My answer");
  });
});
