import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";
import { editAnalystText } from "../../src/analysis/analystEdits.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";
import { awaitActivityEntry } from "../helpers/activityLog.js";
import { enableCaseAi } from "../helpers/enableCaseAi.js";

// #3961: a model reply with no narrative text ({} or whitespace) used to replace the saved AI
// narrative with "" and answer as a success. It now leaves the saved narrative alone and says the
// model returned nothing. Synthetic data only.

const SAVED = "Saved AI narrative of the synthetic intrusion.";
const NOTHING = "the model returned no narrative — the saved narrative is unchanged";

class Reply implements AIProvider {
  readonly name = "reply";
  readonly model = "reply-1";
  constructor(private readonly rawText: string) {}
  async analyze(_req: AnalyzeRequest): Promise<AnalyzeResult> {
    return { rawText: this.rawText };
  }
}

const events = (): ForensicEvent[] => [
  {
    id: "h0",
    timestamp: "2026-05-20T01:00:00Z",
    description: "high detection a",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  },
];

async function harness(rawText: string, seed: (s: InvestigationState) => InvestigationState = (s) => s) {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-3961-")));
  const stateStore = new StateStore(store);
  const activityLogStore = new ActivityLogStore(store);
  const provider = new Reply(rawText);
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
  await stateStore.save(seed({ ...emptyState("c1"), narrativeTimeline: SAVED, forensicTimeline: events() }));
  return { app, stateStore };
}

describe("POST /cases/:id/narrative when the model returns no narrative (#3961)", () => {
  for (const [label, raw] of [
    ["an empty object", "{}"],
    ["whitespace-only text", JSON.stringify({ narrativeTimeline: "  \n " })],
  ] as const) {
    it(`keeps the saved narrative and says nothing was generated — ${label}`, async () => {
      const h = await harness(raw);
      const res = await request(h.app).post("/cases/c1/narrative").send({});
      expect(res.status).toBe(200);
      expect(res.body).toMatchObject({
        narrativeTimeline: SAVED,
        aiVersionPending: false,
        nothingGenerated: true,
        message: NOTHING,
      });
      expect((await h.stateStore.load("c1")).narrativeTimeline).toBe(SAVED);
      const entry = await awaitActivityEntry(h.app, "c1", "narrative");
      expect(entry.detail).toBe(NOTHING);
    });
  }

  it("leaves an edited narrative and its waiting AI version as they were", async () => {
    const h = await harness("{}", (s) => {
      const edited = editAnalystText(s, "narrativeTimeline", "My story", "alice", "2026-12-01T00:00:00Z");
      const mark = edited.analystEdits!.narrativeTimeline!;
      return {
        ...edited,
        analystEdits: {
          ...edited.analystEdits,
          narrativeTimeline: { ...mark, aiVersion: "Earlier AI story" },
        },
      };
    });
    const res = await request(h.app).post("/cases/c1/narrative").send({});
    expect(res.body).toMatchObject({ narrativeTimeline: "My story", nothingGenerated: true });
    const s = await h.stateStore.load("c1");
    expect(s.narrativeTimeline).toBe("My story");
    expect(s.analystEdits?.narrativeTimeline?.aiVersion).toBe("Earlier AI story");
  });

  it("a real narrative still saves and carries no nothing-generated flag", async () => {
    const h = await harness(JSON.stringify({ narrativeTimeline: "Fresh story" }));
    const res = await request(h.app).post("/cases/c1/narrative").send({});
    expect(res.body).toEqual({ narrativeTimeline: "Fresh story", aiVersionPending: false });
    expect((await h.stateStore.load("c1")).narrativeTimeline).toBe("Fresh story");
  });
});
