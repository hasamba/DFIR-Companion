import { access, mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { AnalysisRunStore } from "../../src/analysis/analysisRunStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { SynthMetaStore } from "../../src/analysis/synthMeta.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { CustomEntitiesStore } from "../../src/analysis/anonEntities.js";
import { AnonControlStore } from "../../src/analysis/anonControl.js";
import { HostDuplicateDismissalStore } from "../../src/analysis/hostDuplicateDismissals.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { AiControlStore } from "../../src/analysis/aiControl.js";
import { AiCostStore } from "../../src/analysis/aiCost.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { WatsonChatStore } from "../../src/analysis/ai/watson/chatStore.js";
import { resolveRequestPolicy } from "../../src/auth/policy.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";

// #2491 — POST /cases/:id/ai-preview: the first request an action would send, clear and masked,
// with nothing sent, nothing spent and nothing recorded.

const HOST = "ACME-FS02";

class Recording implements AIProvider {
  readonly name = "rec";
  readonly model = "m";
  readonly sent: AnalyzeRequest[] = [];
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.sent.push(req);
    return { rawText: "{}" };
  }
}

async function harness(
  withProvider = true,
  opts: {
    emptyTimeline?: boolean;
    noState?: boolean;
    runStore?: boolean;
    outOfDate?: boolean;
    hostGate?: boolean;
  } = {},
) {
  const root = await mkdtemp(join(tmpdir(), "dfir-ai-preview-route-"));
  const store = new CaseStore(root);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(store);
  const state = emptyState("c1");
  state.forensicTimeline = opts.emptyTimeline
    ? []
    : [
        {
          id: "e1",
          timestamp: "2026-01-01T00:00:00Z",
          description: `whoami on ${HOST}`,
          severity: "High",
          mitreTechniques: [],
          relatedFindingIds: [],
          sourceScreenshots: [],
          asset: HOST,
        },
      ];
  if (!opts.noState) await stateStore.save(state); // noState: a fresh case never saved (#3867)
  const customEntitiesStore = new CustomEntitiesStore(store);
  await customEntitiesStore.save("c1", [{ value: HOST, category: "HOST" }]);
  const provider = new Recording();
  const synthMetaStore = new SynthMetaStore(store);
  if (opts.outOfDate) await synthMetaStore.markOutOfDate("c1", "AI turned on"); // #3902
  const superTimelineStore = new SuperTimelineStore(store);
  const analysisRunStore = opts.runStore ? new AnalysisRunStore(store, { appVersion: "0.0.0" }) : undefined;
  const pipeline = new AnalysisPipeline({
    ...(analysisRunStore ? { analysisRunStore } : {}),
    ...(opts.hostGate ? { hostDuplicateDismissalStore: new HostDuplicateDismissalStore(store) } : {}),
    provider: withProvider ? provider : undefined,
    synthesisProvider: withProvider ? provider : undefined,
    stateStore,
    stateLock: new StateLock(),
    aiCostStore: new AiCostStore(store),
    anonStore: new AnonControlStore(store),
    customEntitiesStore,
    retries: 0,
    synthMetaStore,
    superTimelineStore,
    imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
  });
  const activityLogStore = new ActivityLogStore(store);
  const aiControlStore = new AiControlStore(store);
  await aiControlStore.save("c1", { enabled: true, lastAnalyzedSeq: 0 });
  const app = createApp(store, {
    stateStore,
    pipeline,
    superTimelineStore,
    activityLogStore,
    watsonChatStore: new WatsonChatStore(store),
    watsonProvider: () => (withProvider ? provider : undefined),
  });
  return { app, provider, activityLogStore, root, pipeline };
}

describe("POST /cases/:id/ai-preview", () => {
  it("returns the first request, clear and masked, and sends nothing", async () => {
    const { app, provider, activityLogStore } = await harness();
    const res = await request(app)
      .post("/cases/c1/ai-preview")
      .send({ action: "watson", params: { text: `what ran on ${HOST}?` } });
    expect(res.status).toBe(200);
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.body).toMatchObject({ action: "watson", outcome: "captured" });
    expect(res.body.call.kind).toBe("watson");
    expect(res.body.call.clearPrompt).toContain(HOST);
    expect(res.body.call.maskedPrompt).not.toContain(HOST);
    expect(typeof res.body.call.systemPrompt).toBe("string");
    expect(provider.sent).toHaveLength(0);
    expect(await activityLogStore.load("c1")).toEqual([]); // no activity entry, no clear text kept
  });

  it("names the multi-request limit for an action that asks more than once", async () => {
    const { app } = await harness();
    const res = await request(app).post("/cases/c1/ai-preview").send({ action: "deep-pass" });
    expect(res.status).toBe(200);
    expect(res.body.multiRequest).toMatch(/first batch/);
  });

  // #4189: the real press reads the host names first; that read opens the super-timeline's storage,
  // which a preview may not do, so the preview skips the check and still shows the first batch.
  it("deep pass shows its first batch when the super-timeline was never opened", async () => {
    const { app, provider } = await harness(true, { hostGate: true });
    const res = await request(app).post("/cases/c1/ai-preview").send({ action: "deep-pass" });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ action: "deep-pass", outcome: "captured" });
    expect(provider.sent).toHaveLength(0);
  });

  // #3789: a second look with nothing to promote never asks the model, so the preview says so — it
  // must not trip over the sweep record (state/synth-meta.json) and report a storage upgrade.
  it("second look with nothing to promote reports no-ai-call and records nothing", async () => {
    const { app, provider, root } = await harness(true, { emptyTimeline: true });
    const res = await request(app).post("/cases/c1/ai-preview").send({ action: "second-look" });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ action: "second-look", outcome: "no-ai-call" });
    expect(res.body.message).toMatch(/would not call the AI/);
    expect(provider.sent).toHaveLength(0);
    await expect(access(join(root, "c1", "state", "synth-meta.json"))).rejects.toThrow();
  });

  // #3888: a deep pass on a case with nothing above the floor never asks the model, so the preview
  // says so — it must not trip over the run record (state/analysis-runs) and report a storage upgrade.
  it("deep pass on an empty timeline reports no-ai-call and records nothing", async () => {
    const { app, provider, root } = await harness(true, { emptyTimeline: true, runStore: true });
    const res = await request(app).post("/cases/c1/ai-preview").send({ action: "deep-pass" });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ action: "deep-pass", outcome: "no-ai-call" });
    expect(res.body.message).toMatch(/would not call the AI/);
    expect(provider.sent).toHaveLength(0);
    await expect(access(join(root, "c1", "state", "analysis-runs"))).rejects.toThrow();
  });

  it("a real deep pass on the same empty case still records its run", async () => {
    const { pipeline, root } = await harness(true, { emptyTimeline: true, runStore: true });
    await pipeline.deepPass("c1", { minSeverity: "Low" });
    await expect(access(join(root, "c1", "state", "analysis-runs"))).resolves.toBeUndefined();
  });

  // #3867: a brand-new case has no state database at all; the preview's load must not post the
  // storage-upgrade write and answer with the upgrade sentence.
  it("second look on a fresh case with no saved state reports no-ai-call and creates nothing", async () => {
    const { app, provider, root } = await harness(true, { noState: true });
    const res = await request(app).post("/cases/c1/ai-preview").send({ action: "second-look" });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ action: "second-look", outcome: "no-ai-call" });
    expect(provider.sent).toHaveLength(0);
    await expect(access(join(root, "c1", "state", "investigation.sqlite"))).rejects.toThrow();
    await expect(access(join(root, "c1", "state", "synth-meta.json"))).rejects.toThrow();
  });

  // #3902: with AI turned on, a fresh or empty case owes a synthesis. Clearing that marker is a write,
  // so the preview must leave it in place and say there is nothing to send — not a storage upgrade.
  it("synthesis and deep pass on an empty case with an out-of-date marker record nothing", async () => {
    const { app, provider, root } = await harness(true, { emptyTimeline: true, outOfDate: true });
    const metaPath = join(root, "c1", "state", "synth-meta.json");
    const before = await readFile(metaPath, "utf8");
    for (const action of ["synthesis", "deep-pass"]) {
      const res = await request(app).post("/cases/c1/ai-preview").send({ action });
      expect(res.status).toBe(200);
      expect(res.body).toMatchObject({ action, outcome: "no-ai-call" });
    }
    expect(provider.sent).toHaveLength(0);
    expect(await readFile(metaPath, "utf8")).toBe(before);
  });

  // #3902: a fresh case has no database and no legacy super-timeline files, so there is nothing to
  // migrate and the view-summary preview must not post the migration write; it shows what the real
  // press would answer instead.
  it("view summary on a fresh case answers the real outcome, not a storage upgrade, and creates nothing", async () => {
    const { app, provider, root } = await harness(true, { noState: true });
    const res = await request(app).post("/cases/c1/ai-preview").send({ action: "view-summary" });
    // The real button's own answer on an empty case, not the storage-upgrade sentence.
    expect(res.body.error).toMatch(/no events match/);
    expect(res.body.error).not.toMatch(/storage/);
    expect(provider.sent).toHaveLength(0);
    await expect(access(join(root, "c1", "state", "investigation.sqlite"))).rejects.toThrow();
  });

  it("view summary with a legacy super-timeline file still reports the pending storage upgrade", async () => {
    const { app, root } = await harness(true, { noState: true });
    const legacy = join(root, "c1", "state", "super-timeline.json");
    await mkdir(join(root, "c1", "state"), { recursive: true });
    await writeFile(legacy, "[]");
    const res = await request(app).post("/cases/c1/ai-preview").send({ action: "view-summary" });
    expect(res.status).toBe(409);
    expect(res.body.error).toMatch(/storage/);
    expect(await readFile(legacy, "utf8")).toBe("[]");
    await expect(access(join(root, "c1", "state", "investigation.sqlite"))).rejects.toThrow();
  });

  it("400 for an unknown action or a missing parameter; 404 for an unknown case", async () => {
    const { app } = await harness();
    expect((await request(app).post("/cases/c1/ai-preview").send({ action: "nope" })).status).toBe(400);
    expect((await request(app).post("/cases/c1/ai-preview").send({ action: "__proto__" })).status).toBe(400);
    const missing = await request(app).post("/cases/c1/ai-preview").send({ action: "explain-event" });
    expect(missing.status).toBe(400);
    expect(missing.body.error).toMatch(/eventId/);
    const noDraft = await request(app).post("/cases/c1/ai-preview").send({ action: "watson", params: {} });
    expect(noDraft.status).toBe(400);
    expect(noDraft.body.error).toMatch(/text is required/);
    expect(
      (
        await request(app)
          .post("/cases/zz/ai-preview")
          .send({ action: "watson", params: { text: "q" } })
      ).status,
    ).toBe(404);
  });

  it("501 without an AI provider", async () => {
    const { app } = await harness(false);
    expect((await request(app).post("/cases/c1/ai-preview").send({ action: "synthesis" })).status).toBe(501);
  });

  it("needs the same team permission as running the action (case write)", () => {
    expect(resolveRequestPolicy("POST", "/cases/c1/ai-preview")).toEqual(
      resolveRequestPolicy("POST", "/cases/c1/synthesize"),
    );
    expect(resolveRequestPolicy("POST", "/cases/c1/ai-preview")).toMatchObject({ permission: "write" });
  });
});
