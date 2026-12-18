import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { AnalysisRunStore } from "../../src/analysis/analysisRunStore.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";
import { closedDuringRunMessage } from "../../src/routes/caseCloseJobs.js";
import { pollFor } from "../helpers/poll.js";
import { awaitActivityEntry } from "../helpers/activityLog.js";
import { enableCaseAi } from "../helpers/enableCaseAi.js";

// #3837: a narrative generation or a deep pass that was running when the analyst closed the case
// used to write into the closed case: the narrative saved its text into state, and a deep pass the
// close aborted recorded a failed run and a "CANCELLED" activity line. Both now discard the result
// with a 409, as #3776 does for second opinion, second look, Jev review and containment check.

const NEW_NARRATIVE = "Generated narrative after the AI call returned.";
const OLD_NARRATIVE = "Narrative the case held when it was closed.";

/** Replies to every call once the test releases it; deep-pass reads wait for their job's abort. */
class GatedProvider implements AIProvider {
  readonly name = "gated";
  readonly model = "gated-model";
  started = 0;
  private release!: () => void;
  readonly gate = new Promise<void>((resolve) => {
    this.release = resolve;
  });

  open(): void {
    this.release();
  }

  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.started += 1;
    if (/ONE SLICE/i.test(req.systemPrompt)) return this.observe(req.signal);
    await this.gate;
    return { rawText: JSON.stringify({ narrativeTimeline: NEW_NARRATIVE }) };
  }

  private observe(signal?: AbortSignal): Promise<AnalyzeResult> {
    return new Promise((resolve, reject) => {
      const abort = () => reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
      if (signal?.aborted) return abort();
      signal?.addEventListener("abort", abort, { once: true });
      void this.gate.then(() =>
        resolve({
          rawText: JSON.stringify({ observations: [{ summary: "s", eventIds: ["h0"], whyItMatters: "w" }] }),
        }),
      );
    });
  }
}

function events(): ForensicEvent[] {
  return Array.from({ length: 4 }, (_, i) => ({
    id: `h${i}`,
    timestamp: `2026-05-20T0${i}:00:00Z`,
    description: `high detection ${"abcd"[i]}`,
    severity: "High" as const,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  }));
}

async function harness() {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-3837-")));
  const stateStore = new StateStore(store);
  const activityLogStore = new ActivityLogStore(store);
  const analysisRunStore = new AnalysisRunStore(store, { appVersion: "test" });
  const jobManager = new JobManager({ perCaseConcurrency: 4, globalConcurrency: 4 });
  await jobManager.ready();
  const provider = new GatedProvider();
  const pipeline = buildRuntimePipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    store,
    analysisRunStore,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, { pipeline, stateStore, jobManager, activityLogStore, aiConfigured: true });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  await enableCaseAi(store, "c1");
  await stateStore.save({
    ...emptyState("c1"),
    narrativeTimeline: OLD_NARRATIVE,
    forensicTimeline: events(),
  });
  return { app, stateStore, activityLogStore, analysisRunStore, jobManager, provider };
}

type Harness = Awaited<ReturnType<typeof harness>>;

const close = (h: Harness) => request(h.app).patch("/cases/c1/status").send({ status: "closed" });

/** The activity-log actions on the case, after a fire-and-forget write has had time to land. */
async function actions(h: Harness): Promise<string[]> {
  await new Promise((resolve) => setTimeout(resolve, 150));
  return (await h.activityLogStore.load("c1")).map((e) => e.action);
}

async function deepPassJob(h: Harness) {
  await pollFor("the first deep-pass read to start", async () => (h.provider.started > 0 ? true : undefined));
  return pollFor("the deep-pass job to be running", async () =>
    h.jobManager.list("c1").find((j) => j.kind === "deep-pass" && j.status === "running"),
  );
}

describe("a narrative closed mid-run saves nothing (#3837)", () => {
  it("answers 409, keeps the old narrative and writes no narrative activity line", async () => {
    const h = await harness();
    const pending = request(h.app)
      .post("/cases/c1/narrative")
      .send({})
      .then((r) => r);
    await pollFor("the narrative call to start", async () => (h.provider.started > 0 ? true : undefined));
    expect((await close(h)).status).toBe(200);
    h.provider.open();
    const res = await pending;
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(closedDuringRunMessage("narrative generation"));
    expect((await h.stateStore.load("c1")).narrativeTimeline).toBe(OLD_NARRATIVE);
    expect(await actions(h)).not.toContain("narrative");
  });

  it("still saves the narrative on a case that stays open", async () => {
    const h = await harness();
    h.provider.open();
    const res = await request(h.app).post("/cases/c1/narrative").send({});
    expect(res.status).toBe(200);
    expect((await h.stateStore.load("c1")).narrativeTimeline).toBe(NEW_NARRATIVE);
    await awaitActivityEntry(h.app, "c1", "narrative");
  });
});

describe("a deep pass that Close stopped leaves no record in the closed case (#3837)", () => {
  it("answers 409 with no failed run row and no deep-pass activity line", async () => {
    const h = await harness();
    const pending = request(h.app)
      .post("/cases/c1/deep-pass")
      .send({ minSeverity: "High" })
      .then((r) => r);
    await deepPassJob(h);
    expect((await close(h)).status).toBe(200);
    const res = await pending;
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(closedDuringRunMessage("deep pass"));
    expect(await h.analysisRunStore.list("c1")).toEqual([]);
    expect(await actions(h)).not.toContain("deep-pass");
  });

  it("an analyst's own Cancel on an open case still records the failed run and the activity line", async () => {
    const h = await harness();
    const pending = request(h.app)
      .post("/cases/c1/deep-pass")
      .send({ minSeverity: "High" })
      .then((r) => r);
    const job = await deepPassJob(h);
    expect((await h.jobManager.cancel(job.id)).ok).toBe(true);
    const res = await pending;
    expect(res.status).toBe(200);
    expect(res.body.aborted).toBe(true);
    const runs = await h.analysisRunStore.list("c1");
    expect(runs.map((r) => r.status)).toEqual(["failed"]);
    const entry = await awaitActivityEntry(h.app, "c1", "deep-pass");
    expect(entry.detail).toContain("CANCELLED, nothing was written");
  });
});
