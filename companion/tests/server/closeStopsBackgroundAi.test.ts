import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp, readdir, readFile } from "node:fs/promises";
import { createServer, request as httpRequest, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import request from "supertest";
import { resetLimiters } from "../../src/http/rateLimiter.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SecondOpinionStore } from "../../src/analysis/secondOpinionStore.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { AiCostStore } from "../../src/analysis/aiCost.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { watsonRuns } from "../../src/analysis/ai/watson/runRegistry.js";
import { WATSON_CASE_CLOSED_TEXT } from "../../src/routes/caseCloseJobs.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { enableCaseAi } from "../helpers/enableCaseAi.js";
import { pollFor } from "../helpers/poll.js";
import { JEV_JOB_ENV, jevJobCase, startJevStub } from "../helpers/jevJobHarness.js";

// #3776: a second opinion, missed-evidence review, containment check or Watson round that was in
// flight when the analyst closed the case used to save its result, cost and activity into the
// closed case. Now it saves nothing and the analyst gets a 409 that says the result was discarded.

/** Every file under the case folder with its bytes, to prove nothing was written after Close. */
async function snapshot(dir: string): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  const walk = async (d: string): Promise<void> => {
    for (const e of await readdir(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) await walk(p);
      else
        out[p.slice(dir.length).split(sep).join("/")] = createHash("sha256")
          .update(await readFile(p))
          .digest("hex")
          .slice(0, 12);
    }
  };
  await walk(dir);
  return out;
}

/**
 * The case folder minus the AI cost ledger. A provider that ignores the abort and answers anyway is
 * billed, and providerCall records that one real spend (the known residual named in #3776).
 */
async function snapshotButCost(dir: string): Promise<Record<string, string>> {
  const { ["/state/ai-cost.json"]: _cost, ...rest } = await snapshot(dir);
  return rest;
}

const settle = () => new Promise((r) => setTimeout(r, 100)); // fire-and-forget activity writes

function gate() {
  let open!: () => void;
  const opened = new Promise<void>((r) => (open = r));
  let started!: () => void;
  const running = new Promise<void>((r) => (started = r));
  return { open, opened, started, running };
}

const SYNTH = JSON.stringify({
  findings: [
    {
      id: "f1",
      severity: "High",
      confidence: 80,
      title: "Shared finding",
      description: "d",
      relatedIocs: [],
      mitreTechniques: [],
      status: "open",
      relatedEventIds: [],
    },
  ],
  iocs: [],
  mitreTechniques: [],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "",
  summary: "s",
  forensicEvents: [],
  attackerPath: "",
  keyQuestions: [],
  nextSteps: [],
});
const RECONCILE = JSON.stringify({ summary: "agree", verdicts: [] });

/** B's own extra finding, so A and B disagree and the referee is asked. */
const SYNTH_B = JSON.stringify({
  ...JSON.parse(SYNTH),
  findings: [
    { ...JSON.parse(SYNTH).findings[0], relatedEventIds: ["e1"] },
    {
      ...JSON.parse(SYNTH).findings[0],
      id: "f2",
      severity: "Critical",
      title: "Lateral movement via PsExec",
      description: "a PsExec service was installed on a second host",
      relatedEventIds: ["e1"],
    },
  ],
});

/**
 * Answers at once, or (held) holds its first synthesis until the test opens the gate. The referee
 * answers, fails, or (hold) waits on its own gate.
 */
class GatedProvider implements AIProvider {
  readonly name: string;
  readonly model: string;
  readonly g = gate();
  readonly rg = gate();
  referee: "answer" | "fail" | "hold" = "answer";
  constructor(
    label: string,
    private readonly held: boolean,
    private readonly synth = SYNTH,
  ) {
    this.name = label;
    this.model = label;
  }
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    if (/RECONCILING/i.test(req.systemPrompt)) {
      if (this.referee === "fail") throw new Error("referee unavailable");
      if (this.referee === "hold") {
        this.rg.started();
        await this.rg.opened;
      }
      return { rawText: RECONCILE };
    }
    if (this.held) {
      this.g.started();
      await this.g.opened;
    }
    return { rawText: this.synth };
  }
}

async function secondOpinionCase(hold: "A" | "B" | null) {
  const root = await mkdtemp(join(tmpdir(), "dfir-3776-so-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const secondOpinionStore = new SecondOpinionStore(store);
  const a = new GatedProvider("model-a", hold === "A");
  const b = new GatedProvider("model-b", hold === "B", SYNTH_B);
  const jobManager = new JobManager({ perCaseConcurrency: 1 });
  const pipeline = buildRuntimePipeline({
    provider: a,
    synthesisProvider: a,
    stateStore,
    store,
    secondOpinionProvider: b,
    secondOpinionStore,
    synthesisModelLabel: "model-A",
    secondOpinionModelLabel: "model-B",
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, {
    pipeline,
    stateStore,
    aiConfigured: true,
    secondOpinionStore,
    secondOpinionEnabled: true,
    jobManager,
    aiCostStore: new AiCostStore(store),
    activityLogStore: new ActivityLogStore(store),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  await enableCaseAi(store, "c1");
  const state = emptyState("c1");
  state.forensicTimeline.push({
    id: "e1",
    timestamp: "2026-06-10T00:00:00.000Z",
    description: "beaconing to 192.0.2.10",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  });
  await stateStore.save(state);
  return { app, store, stateStore, jobManager, a, held: hold === "A" ? a : b };
}

beforeEach(() => resetLimiters());

describe("a second opinion in flight at Close saves nothing (#3776)", () => {
  it("model B answering after Close: 409, no record, no activity, no synth-meta", async () => {
    const { app, store, jobManager, held } = await secondOpinionCase("B");
    const pending = request(app)
      .post("/cases/c1/second-opinion")
      .send({})
      .then((r) => r);
    await held.g.running;
    expect((await request(app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
    await settle();
    const before = await snapshotButCost(store.caseDir("c1"));
    held.g.open();
    const res = await pending;
    await settle();

    expect(res.status).toBe(409);
    expect(res.body.error).toMatch(/closed or archived while the second opinion ran.*discarded/);
    expect((await request(app).get("/cases/c1/second-opinion")).body).toBeNull();
    expect(await snapshotButCost(store.caseDir("c1"))).toEqual(before);
    const job = jobManager.list("c1").find((j) => j.kind === "second-opinion");
    expect(job?.status).toBe("failed");
  });

  it("a stale primary re-synthesized in pass 0 is not persisted after Close", async () => {
    const { app, store, stateStore, held } = await secondOpinionCase("A");
    const findingsBefore = JSON.stringify((await stateStore.load("c1")).findings);
    const pending = request(app)
      .post("/cases/c1/second-opinion")
      .send({})
      .then((r) => r);
    await held.g.running;
    expect((await request(app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
    await settle();
    const before = await snapshotButCost(store.caseDir("c1"));
    held.g.open();
    const res = await pending;
    await settle();

    expect(res.status).toBe(409);
    expect(JSON.stringify((await stateStore.load("c1")).findings)).toBe(findingsBefore);
    expect(await snapshotButCost(store.caseDir("c1"))).toEqual(before);
  });
});

describe("a referee re-run in flight at Close saves nothing (#3776)", () => {
  it("the referee answering after Close: 409, the saved record keeps its failure", async () => {
    const { app, store, a } = await secondOpinionCase(null);
    a.referee = "fail";
    const first = await request(app).post("/cases/c1/second-opinion").send({});
    expect(first.status).toBe(200);
    expect(first.body.refereeError).toBeTruthy();
    a.referee = "hold";
    const pending = request(app)
      .post("/cases/c1/second-opinion/referee")
      .send({})
      .then((r) => r);
    await a.rg.running;
    expect((await request(app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
    await settle();
    const before = await snapshotButCost(store.caseDir("c1"));
    a.rg.open();
    const res = await pending;
    await settle();
    expect(res.status).toBe(409);
    expect(res.body.error).toMatch(/second-opinion referee ran.*discarded/);
    expect((await request(app).get("/cases/c1/second-opinion")).body.refereeError).toBeTruthy();
    expect(await snapshotButCost(store.caseDir("c1"))).toEqual(before);
  });
});

/** A proxy in front of the Jev stand-in that holds every request until the test opens it. */
async function heldJevProxy(): Promise<{ g: ReturnType<typeof gate>; close: () => Promise<void> }> {
  const target = new URL(process.env.DFIR_JEV_BASE_URL!);
  const g = gate();
  const server: Server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      g.started();
      void g.opened.then(() => {
        const fwd = httpRequest(
          {
            host: target.hostname,
            port: target.port,
            path: req.url,
            method: req.method,
            headers: req.headers,
          },
          (up) => {
            res.writeHead(up.statusCode ?? 502, up.headers);
            up.pipe(res);
          },
        );
        fwd.end(body);
      });
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as AddressInfo).port;
  process.env.DFIR_JEV_BASE_URL = `http://127.0.0.1:${port}${target.pathname}`;
  return { g, close: () => new Promise<void>((resolve) => server.close(() => resolve())) };
}

describe("a Jev run in flight at Close saves nothing (#3776)", () => {
  const saved: Record<string, string | undefined> = {};
  let stub: { close: () => Promise<void> };
  beforeEach(async () => {
    for (const k of JEV_JOB_ENV) saved[k] = process.env[k];
    delete process.env.DFIR_ANONYMIZE;
    stub = await startJevStub(() => "answer");
  });
  afterEach(async () => {
    for (const k of JEV_JOB_ENV) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
    await stub.close();
  });

  const jevCase = (jobManager: JobManager) =>
    jevJobCase({
      jobManager,
      appOptions: (cases) => ({
        aiCostStore: new AiCostStore(cases),
        activityLogStore: new ActivityLogStore(cases),
      }),
    });

  for (const [label, path, what] of [
    ["missed-evidence review", "/cases/c1/jev/review", /missed-evidence review ran/],
    ["containment check", "/cases/c1/findings/f1/containment-check", /containment check ran/],
  ] as const) {
    it(`${label}: Jev answering after Close → 409 and the case is unchanged`, async () => {
      const proxy = await heldJevProxy();
      try {
        const { app, cases } = await jevCase(new JobManager({ perCaseConcurrency: 1 }));
        const pending = request(app)
          .post(path)
          .send({})
          .then((r) => r);
        await proxy.g.running;
        expect((await request(app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
        await settle();
        const before = await snapshot(cases.caseDir("c1"));
        proxy.g.open();
        const res = await pending;
        await settle();
        expect(res.status).toBe(409);
        expect(res.body.error).toMatch(what);
        expect(await snapshot(cases.caseDir("c1"))).toEqual(before);
      } finally {
        await proxy.close();
      }
    });

    it(`${label}: queued behind another job, it starts after Close → 409, Jev never called`, async () => {
      const jm = new JobManager({ globalConcurrency: 1, perCaseConcurrency: 1 });
      const { app, cases } = await jevCase(jm);
      const busy = jm.register({ caseId: "c1", kind: "import", label: "import" });
      await busy.ready;
      const kind = label === "containment check" ? "containment-check" : "jev-review";
      const pending = request(app)
        .post(path)
        .send({})
        .then((r) => r);
      await pollFor("queued", async () =>
        jm.list("c1").find((j) => j.kind === kind)?.status === "queued" ? true : undefined,
      );
      expect((await request(app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
      await settle();
      const before = await snapshot(cases.caseDir("c1"));
      await jm.finish(busy.jobId);
      const res = await pending;
      await settle();
      expect(res.status).toBe(409);
      expect(await snapshot(cases.caseDir("c1"))).toEqual(before);
      expect(jm.list("c1").find((j) => j.kind === kind)?.status).toBe("failed");
    });
  }
});

describe("Close stops the case's Watson rounds (#3776)", () => {
  it("closing aborts a running Watson round with the case-closed note", async () => {
    const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-3776-w-")));
    const app = createApp(store, {});
    await request(app)
      .post("/cases")
      .send({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
    const run = watsonRuns.begin("c1", { kind: "analyst" });
    try {
      expect((await request(app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
      expect(run.signal.aborted).toBe(true);
      expect((run.signal.reason as Error).message).toBe(WATSON_CASE_CLOSED_TEXT);
    } finally {
      run.end();
    }
  });
});

describe("Close stops a running second look (#3776)", () => {
  it("closing cancels the second-look job, which answers 499", async () => {
    const jobManager = new JobManager({ perCaseConcurrency: 4, globalConcurrency: 4 });
    await jobManager.ready();
    const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-3776-sl-")));
    const stateStore = new StateStore(store);
    const pipeline = buildRuntimePipeline({
      provider: undefined,
      stateStore,
      store,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });
    let started = 0;
    // A second look that never ends on its own: it waits until its job's signal aborts.
    Object.assign(pipeline, {
      secondLook: (_caseId: string, opts?: { signal?: AbortSignal }) =>
        new Promise<never>((_resolve, reject) => {
          started += 1;
          const abort = () => reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
          if (opts?.signal?.aborted) return abort();
          opts?.signal?.addEventListener("abort", abort, { once: true });
        }),
    });
    const app = createApp(store, {
      stateStore,
      pipeline,
      jobManager,
      superTimelineStore: new SuperTimelineStore(store),
    });
    await request(app)
      .post("/cases")
      .send({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
    const pending = request(app)
      .post("/cases/c1/second-look")
      .send({ resynthesize: false })
      .then((r) => r);
    await pollFor("the second look to start", async () => (started > 0 ? true : undefined));
    expect((await request(app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
    expect(jobManager.list("c1").find((j) => j.kind === "second-look")?.status).toBe("cancelled");
    expect((await pending).status).toBe(499);
  });
});

describe("archiving stops the case's Watson rounds (#3776)", () => {
  it("archiving a closed case aborts a Watson round still registered on it", async () => {
    const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-3776-wa-")));
    const app = createApp(store, {});
    await request(app)
      .post("/cases")
      .send({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
    expect((await request(app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
    const run = watsonRuns.begin("c1", { kind: "reaction" });
    try {
      const res = await request(app).post("/cases/c1/archive").send({ removeFromList: true });
      expect(res.status).toBe(200);
      expect(res.body.removedFromList).toBe(true);
      expect(run.signal.aborted).toBe(true);
      expect((run.signal.reason as Error).message).toBe(WATSON_CASE_CLOSED_TEXT);
    } finally {
      run.end();
    }
  });
});
