import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";

// #3954: an offset or limit past the safe-integer range reached SQLite's LIMIT/OFFSET and the page
// answered 500 "datatype mismatch". A page past the end is an empty page, never an engine error.
async function oneRowApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-super-offset-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const superTimelineStore = new SuperTimelineStore(store);
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, { pipeline, stateStore, superTimelineStore });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  await superTimelineStore.append("c1", [
    {
      id: "e-one",
      timestamp: "2026-06-01T12:00:00Z",
      description: "synthetic event",
      severity: "Low",
      sources: ["ToolA"],
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
    },
  ]);
  return app;
}

describe("super-timeline paging past the safe-integer range (#3954)", () => {
  it.each(["99999999999999999999", "1e30", "9007199254740993"])(
    "offset=%s answers an empty page, not a 500",
    async (offset) => {
      const app = await oneRowApp();
      const r = await request(app).get(`/cases/c1/super-timeline?offset=${offset}`);
      expect(r.status).toBe(200);
      expect(r.body.events).toEqual([]);
      expect(r.body.total).toBe(1);
    },
  );

  it("a huge limit still answers the page", async () => {
    const app = await oneRowApp();
    const r = await request(app).get(`/cases/c1/super-timeline?limit=1e30`);
    expect(r.status).toBe(200);
    expect(r.body.events.map((e: { id: string }) => e.id)).toEqual(["e-one"]);
  });

  it("a huge offset with a text search answers an empty page", async () => {
    const app = await oneRowApp();
    const r = await request(app).get(`/cases/c1/super-timeline?q=synthetic&offset=1e30`);
    expect(r.status).toBe(200);
    expect(r.body.events).toEqual([]);
  });
});
