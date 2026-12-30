import { describe, it, expect, vi, afterEach } from "vitest";
import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { CommentsStore } from "../../src/analysis/comments.js";
import { NotebookStore } from "../../src/analysis/notebookStore.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { getServerLogger } from "../../src/logging/serverLogger.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { ClockSkewStore } from "../../src/analysis/clockSkewStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { HostScopeStore } from "../../src/analysis/hostScopeStore.js";
import { SigmaRuleStore } from "../../src/analysis/sigmaRuleStore.js";
import { bundledSigmaDir } from "../../src/analysis/sigmaBundledRules.js";

// #3798: a damaged comments.json, notebook.json or case SQLite store answered GET /comments, GET /tags,
// POST /events and GET /handoff with a raw parser/sqlite 500 that named neither the case nor the file.
// They now answer the same named 409 GET /cases/:id/state does (#2783).

const RAW_TEXT = /Unexpected|JSON input|position|Expected property|file is not a database|malformed|SQLITE_/i;

async function harness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-damaged-side-"));
  const store = new CaseStore(root);
  await store.createCase({ caseId: "INC-1", name: "n", investigator: "i", aiProvider: null });
  const app = createApp(store, {
    stateStore: new StateStore(store),
    commentsStore: new CommentsStore(store),
    notebookStore: new NotebookStore(store),
    tagsStore: new TagsStore(store),
    forensicGateControlStore: new ForensicGateControlStore(store),
    clockSkewStore: new ClockSkewStore(store),
  });
  const stateDir = store.stateDir("INC-1");
  await mkdir(stateDir, { recursive: true });
  return { app, stateDir };
}

async function damageDatabase(stateDir: string): Promise<void> {
  await writeFile(join(stateDir, "investigation.sqlite"), "this is not a sqlite database at all".repeat(200));
}

function expectNamed409(res: request.Response, file: string): void {
  expect(res.status).toBe(409);
  expect(res.body.code).toBe("state_file_corrupt");
  expect(res.body.file).toBe(file);
  expect(res.body.error).toContain("INC-1");
  expect(res.body.error).toContain(`state/${file}`);
  expect(JSON.stringify(res.body)).not.toMatch(RAW_TEXT);
}

const MANUAL_EVENT = {
  timestamp: "2026-01-01T00:00:00Z",
  description: "manual event",
  severity: "High",
};

afterEach(() => vi.restoreAllMocks());

describe("damaged case side files answer a named 409 (#3798)", () => {
  it("a damaged comments.json: GET /comments names the file", async () => {
    const { app, stateDir } = await harness();
    await writeFile(join(stateDir, "comments.json"), "{x", "utf8");
    expectNamed409(await request(app).get("/cases/INC-1/comments"), "comments.json");
  });

  it("a damaged notebook.json: GET /handoff names the file", async () => {
    const { app, stateDir } = await harness();
    await writeFile(join(stateDir, "notebook.json"), "{x", "utf8");
    vi.spyOn(getServerLogger(), "warn").mockImplementation(() => {});
    expectNamed409(await request(app).get("/cases/INC-1/handoff"), "notebook.json");
  });

  it("a damaged SQLite store: GET /tags, POST /tags/tagger-for and POST /events name the file", async () => {
    const { app, stateDir } = await harness();
    await damageDatabase(stateDir);
    vi.spyOn(getServerLogger(), "warn").mockImplementation(() => {});
    expectNamed409(await request(app).get("/cases/INC-1/tags"), "investigation.sqlite");
    expectNamed409(
      await request(app)
        .post("/cases/INC-1/tags/tagger-for")
        .send({ ids: ["e1"] }),
      "investigation.sqlite",
    );
    expectNamed409(await request(app).post("/cases/INC-1/events").send(MANUAL_EVENT), "investigation.sqlite");
  });

  it("a non-array side file still reads as empty, not damaged", async () => {
    const { app, stateDir } = await harness();
    await writeFile(join(stateDir, "comments.json"), '{"not":"an array"}', "utf8");
    const res = await request(app).get("/cases/INC-1/comments");
    expect(res.status).toBe(200);
    expect(res.body).toEqual([]);
  });

  it("a healthy case still answers 200, and a malformed event body is still a 400", async () => {
    const { app } = await harness();
    expect((await request(app).get("/cases/INC-1/comments")).status).toBe(200);
    expect((await request(app).get("/cases/INC-1/tags")).status).toBe(200);
    expect((await request(app).get("/cases/INC-1/handoff")).status).toBe(200);
    expect((await request(app).post("/cases/INC-1/events").send(MANUAL_EVENT)).status).toBe(201);
    expect((await request(app).post("/cases/INC-1/events").send({})).status).toBe(400);
  });
});

describe("damaged per-case settings files answer a named 409 (#3872)", () => {
  it("a damaged forensic-gate.json: GET and PUT /forensic-gate name the file", async () => {
    const { app, stateDir } = await harness();
    await writeFile(join(stateDir, "forensic-gate.json"), "{x", "utf8");
    vi.spyOn(getServerLogger(), "warn").mockImplementation(() => {});
    expectNamed409(await request(app).get("/cases/INC-1/forensic-gate"), "forensic-gate.json");
    expectNamed409(
      await request(app).put("/cases/INC-1/forensic-gate").send({ minSeverity: "High" }),
      "forensic-gate.json",
    );
  });

  it("a damaged clock-skew.json: GET /state (opening the case) names the file", async () => {
    const { app, stateDir } = await harness();
    await writeFile(join(stateDir, "clock-skew.json"), "{x", "utf8");
    vi.spyOn(getServerLogger(), "warn").mockImplementation(() => {});
    expectNamed409(await request(app).get("/cases/INC-1/state"), "clock-skew.json");
  });

  it("a healthy case still answers 200 on /forensic-gate and /state", async () => {
    const { app } = await harness();
    expect((await request(app).get("/cases/INC-1/forensic-gate")).status).toBe(200);
    expect((await request(app).get("/cases/INC-1/state")).status).toBe(200);
  });
});

describe("a job failed by a damaged case database (#3798)", () => {
  it("records the named failure, not the bare sqlite text", async () => {
    vi.spyOn(getServerLogger(), "warn").mockImplementation(() => {});
    const m = new JobManager({});
    const { jobId } = m.register({ caseId: "INC-1", kind: "import" });
    await m.fail(jobId, new Error("file is not a database"), { code: "import_failed", retryable: true });
    const failure = m.get(jobId)!.failure!;
    expect(failure.code).toBe("state_file_corrupt");
    expect(failure.retryable).toBe(false);
    expect(failure.message).toContain("INC-1");
    expect(failure.message).toContain("state/investigation.sqlite");
    expect(failure.message).not.toMatch(RAW_TEXT);
  });

  it("a SyntaxError (the analyst's artifact) keeps its own message and code", async () => {
    const m = new JobManager({});
    const { jobId } = m.register({ caseId: "INC-1", kind: "import" });
    await m.fail(jobId, new SyntaxError("Unexpected token } in upload"), { code: "import_failed" });
    const failure = m.get(jobId)!.failure!;
    expect(failure.code).toBe("import_failed");
    expect(failure.message).toBe("Unexpected token } in upload");
  });
});

// #3890: routes that open the case database through the super-timeline store first answered the raw
// sqlite text ("file is not a database") as a 500. They now answer the named 409.
async function superTimelineHarness() {
  const root = await mkdtemp(join(tmpdir(), "dfir-damaged-super-"));
  const store = new CaseStore(join(root, "cases"));
  await store.createCase({ caseId: "INC-1", name: "n", investigator: "i", aiProvider: null });
  const sigmaRuleStore = new SigmaRuleStore(root, bundledSigmaDir(), {});
  await sigmaRuleStore.init();
  const app = createApp(store, {
    stateStore: new StateStore(store),
    superTimelineStore: new SuperTimelineStore(store),
    hostScopeStore: new HostScopeStore(store),
    sigmaRuleStore,
  });
  const stateDir = store.stateDir("INC-1");
  await mkdir(stateDir, { recursive: true });
  return { app, stateDir };
}

const SUPER_TIMELINE_READS = [
  "/cases/INC-1/super-timeline",
  "/cases/INC-1/super-timeline.jsonl",
  "/cases/INC-1/super-timeline.csv?columns=host",
  "/cases/INC-1/timesketch-omitted?scope=super",
  "/cases/INC-1/host-scope",
  "/cases/INC-1/login-graph",
  "/cases/INC-1/login-graph/edge-events?account=alice&host=WS01",
  "/cases/INC-1/sigma/coverage",
];

describe("damaged case database: super-timeline read routes answer a named 409 (#3890)", () => {
  it.each(SUPER_TIMELINE_READS)("GET %s names the file", async (path) => {
    const { app, stateDir } = await superTimelineHarness();
    await damageDatabase(stateDir);
    vi.spyOn(getServerLogger(), "warn").mockImplementation(() => {});
    const res = await request(app).get(path);
    expectNamed409(res, "investigation.sqlite");
    expect(res.headers["content-type"]).toMatch(/application\/json/);
    expect(res.headers["content-disposition"]).toBeUndefined();
  });

  it("POST /super-timeline/label names the file", async () => {
    const { app, stateDir } = await superTimelineHarness();
    await damageDatabase(stateDir);
    vi.spyOn(getServerLogger(), "warn").mockImplementation(() => {});
    const res = await request(app)
      .post("/cases/INC-1/super-timeline/label")
      .send({ eventId: "e1", labels: ["x"] });
    expectNamed409(res, "investigation.sqlite");
  });

  it("a healthy case still answers 200", async () => {
    const { app } = await superTimelineHarness();
    for (const path of SUPER_TIMELINE_READS) expect((await request(app).get(path)).status, path).toBe(200);
  });
});
