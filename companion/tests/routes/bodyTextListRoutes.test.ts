import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { HypothesisStore } from "../../src/analysis/hypothesisStore.js";
import { NotebookStore } from "../../src/analysis/notebookStore.js";
import { PlaybookStore } from "../../src/analysis/playbookStore.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { deployHuntListProblem, parseDeployHuntBody } from "../../src/routes/huntDeployBody.js";

// #3907: request-body text lists that are stored refuse a non-text entry with a 400 naming it,
// instead of storing "1", "null" or "[object Object]".

async function makeApp() {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-bodytext-")));
  const app = createApp(store, {
    hypothesisStore: new HypothesisStore(store),
    notebookStore: new NotebookStore(store),
    playbookStore: new PlaybookStore(store),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return app;
}

const JUNK = [1, null, { a: 1 }];

describe("hypothesis lists (#3907)", () => {
  it("POST refuses a non-text related technique and stores nothing", async () => {
    const app = await makeApp();
    const res = await request(app).post("/cases/c1/hypotheses").send({ title: "h", relatedTechniques: JUNK });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("relatedTechniques entry 1 must be text, got a number");
    expect((await request(app).get("/cases/c1/hypotheses")).body.hypotheses ?? []).toHaveLength(0);
  });

  it("PATCH refuses a non-text related event id or alternative id", async () => {
    const app = await makeApp();
    const created = (await request(app).post("/cases/c1/hypotheses").send({ title: "h" })).body;
    const ev = await request(app)
      .patch(`/cases/c1/hypotheses/${created.id}`)
      .send({ relatedEventIds: ["e1", { a: 1 }] });
    expect(ev.status).toBe(400);
    expect(ev.body.error).toBe("relatedEventIds entry 2 must be text, got an object");
    const alt = await request(app)
      .patch(`/cases/c1/hypotheses/${created.id}`)
      .send({ alternativeIds: [null] });
    expect(alt.status).toBe(400);
    expect(alt.body.error).toBe("alternativeIds entry 1 must be text, got null");
    const ok = await request(app)
      .patch(`/cases/c1/hypotheses/${created.id}`)
      .send({ relatedTechniques: [" T1059 "] });
    expect(ok.status).toBe(200);
    expect(ok.body.relatedTechniques).toEqual(["T1059"]);
  });
});

describe("notebook linked entities (#3907)", () => {
  it("POST and PATCH refuse a non-text linked entity id", async () => {
    const app = await makeApp();
    const post = await request(app).post("/cases/c1/notebook").send({ text: "t", linkedEntityIds: JUNK });
    expect(post.status).toBe(400);
    expect(post.body.error).toBe("linkedEntityIds entry 1 must be text, got a number");
    const entry = (
      await request(app)
        .post("/cases/c1/notebook")
        .send({ text: "t", linkedEntityIds: ["f1"] })
    ).body;
    expect(entry.linkedEntityIds).toEqual(["f1"]);
    const patch = await request(app)
      .patch(`/cases/c1/notebook/${entry.id}`)
      .send({ linkedEntityIds: ["f1", null] });
    expect(patch.status).toBe(400);
    expect(patch.body.error).toBe("linkedEntityIds entry 2 must be text, got null");
  });
});

describe("playbook dependencies (#3907)", () => {
  it("PATCH refuses a non-text dependsOn entry", async () => {
    const app = await makeApp();
    const task = (await request(app).post("/cases/c1/playbook").send({ title: "t" })).body;
    const res = await request(app)
      .patch(`/cases/c1/playbook/${task.id}`)
      .send({ dependsOn: [{ a: 1 }] });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe("dependsOn entry 1 must be text, got an object");
  });
});

describe("deploy-hunt mitreTechniques (#3907)", () => {
  it("refuses non-text techniques and never coerces them into the parsed body", () => {
    const raw = { vql: "SELECT 1 FROM info()", title: "t", mitreTechniques: JUNK };
    expect(deployHuntListProblem(raw)).toBe("mitreTechniques entry 1 must be text, got a number");
    expect(parseDeployHuntBody(raw).mitreTechniques).toEqual([]);
  });

  it("still accepts a comma string or a list of text", () => {
    for (const mitreTechniques of ["T1059, T1003", ["T1059", " T1003 "]]) {
      const raw = { vql: "SELECT 1 FROM info()", title: "t", mitreTechniques };
      expect(deployHuntListProblem(raw)).toBeNull();
      expect(parseDeployHuntBody(raw).mitreTechniques).toEqual(["T1059", "T1003"]);
    }
    expect(deployHuntListProblem({ vql: "x", title: "t" })).toBeNull();
  });
});
