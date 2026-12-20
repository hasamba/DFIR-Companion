import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { AIProvider, AnalyzeResult } from "../../src/providers/provider.js";
import { closedDuringRunMessage } from "../../src/routes/caseCloseJobs.js";
import { pollFor } from "../helpers/poll.js";
import { awaitActivityEntry } from "../helpers/activityLog.js";
import { enableCaseAi } from "../helpers/enableCaseAi.js";

// #3956: an executive summary that was running when the analyst closed the case used to answer
// 200 and log "executive summary generated" into the closed case. It now answers 409 and writes
// no activity line, as the narrative does (#3837).

const SUMMARY = "Synthetic executive summary.";

/** Replies to every call once the test releases it. */
class GatedProvider implements AIProvider {
  readonly name = "gated";
  readonly model = "gated-model";
  started = 0;
  private release!: () => void;
  private readonly gate = new Promise<void>((resolve) => {
    this.release = resolve;
  });

  open(): void {
    this.release();
  }

  async analyze(): Promise<AnalyzeResult> {
    this.started += 1;
    await this.gate;
    return { rawText: JSON.stringify({ summary: SUMMARY }) };
  }
}

function events(): ForensicEvent[] {
  return Array.from({ length: 3 }, (_, i) => ({
    id: `h${i}`,
    timestamp: `2026-05-20T0${i}:00:00Z`,
    description: `high detection ${"abc"[i]}`,
    severity: "High" as const,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  }));
}

async function harness() {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-3956-")));
  const stateStore = new StateStore(store);
  const activityLogStore = new ActivityLogStore(store);
  const provider = new GatedProvider();
  const pipeline = buildRuntimePipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, { pipeline, stateStore, activityLogStore, aiConfigured: true });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  await enableCaseAi(store, "c1");
  await stateStore.save({ ...emptyState("c1"), forensicTimeline: events() });
  return { app, activityLogStore, provider };
}

type Harness = Awaited<ReturnType<typeof harness>>;

/** The activity-log actions on the case, after a fire-and-forget write has had time to land. */
async function actions(h: Harness): Promise<string[]> {
  await new Promise((resolve) => setTimeout(resolve, 150));
  return (await h.activityLogStore.load("c1")).map((e) => e.action);
}

describe("an executive summary closed mid-run writes nothing (#3956)", () => {
  it("answers 409 and writes no executive-summary activity line", async () => {
    const h = await harness();
    const pending = request(h.app)
      .post("/cases/c1/executive-summary")
      .send({})
      .then((r) => r);
    await pollFor("the summary call to start", async () => (h.provider.started > 0 ? true : undefined));
    expect((await request(h.app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
    h.provider.open();
    const res = await pending;
    expect(res.status).toBe(409);
    expect(res.body.error).toBe(closedDuringRunMessage("executive summary"));
    expect(await actions(h)).not.toContain("executive-summary");
  });

  it("still returns the summary and logs it on a case that stays open", async () => {
    const h = await harness();
    h.provider.open();
    const res = await request(h.app).post("/cases/c1/executive-summary").send({});
    expect(res.status).toBe(200);
    expect(res.body.summary).toBe(SUMMARY);
    await awaitActivityEntry(h.app, "c1", "executive-summary");
  });
});
