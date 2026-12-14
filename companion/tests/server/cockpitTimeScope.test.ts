// The Now panel follows the case's time window (scope), like every other derived panel: an event
// outside the window is not part of the story or its stage cards. All data synthetic.
import { describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";

function ev(id: string, technique: string, timestamp: string): ForensicEvent {
  return {
    id,
    timestamp,
    description: `Event ${id}`,
    severity: "High",
    asset: "WKS-01",
    mitreTechniques: [technique],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-cockpit-scope-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const app = createApp(cases, { stateStore });
  await stateStore.save({
    ...emptyState("c1"),
    forensicTimeline: [
      // Initial access long before the window; execution inside it.
      ev("old", "T1566", "2020-03-01T08:00:00.000Z"),
      ev("new", "T1059", "2026-07-30T09:00:00.000Z"),
    ],
    updatedAt: "2026-07-30T10:00:00.000Z",
  });
  return app;
}

const stageIds = (body: { story: { stages: Array<{ eventIds?: string[] }> } }) =>
  body.story.stages.flatMap((s) => s.eventIds ?? []);

describe("cockpit story follows the time scope", () => {
  it("shows every event when no window is set", async () => {
    const app = await makeApp();
    const res = await request(app).get("/cases/c1/cockpit");
    expect(res.status).toBe(200);
    expect(stageIds(res.body).sort()).toEqual(["new", "old"]);
  });

  it("leaves events outside the window out of the stages and the story's span", async () => {
    const app = await makeApp();
    const set = await request(app)
      .post("/cases/c1/scope")
      .send({ start: "2026-07-01T00:00:00.000Z", end: "2026-08-01T00:00:00.000Z" });
    expect(set.status, JSON.stringify(set.body)).toBe(200);

    const res = await request(app).get("/cases/c1/cockpit");
    expect(res.status).toBe(200);
    expect(stageIds(res.body)).toEqual(["new"]);
    expect(JSON.stringify(res.body.story.shape)).not.toContain("2020-03-01");
  });

  it("still knows the case has evidence when the window holds none of it", async () => {
    const app = await makeApp();
    await request(app)
      .post("/cases/c1/scope")
      .send({ start: "2010-01-01T00:00:00.000Z", end: "2010-02-01T00:00:00.000Z" });
    const res = await request(app).get("/cases/c1/cockpit");
    expect(res.status).toBe(200);
    expect(res.body.story.stages).toEqual([]);
    expect(JSON.stringify(res.body)).not.toContain("gap:import-evidence");
    expect(JSON.stringify(res.body)).not.toContain("blocker:no-evidence");
  });
});
