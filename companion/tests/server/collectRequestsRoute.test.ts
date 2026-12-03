import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-cr-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, { pipeline, stateStore, aiConfigured: false });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { app, stateStore };
}

const row = (id: string, ts: string): ForensicEvent => ({
  id,
  timestamp: ts,
  description: "New-InboxRule by alice@example.test",
  severity: "Medium",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  sources: ["Microsoft 365"],
});

describe("GET /cases/:id/collect-requests (#3231)", () => {
  it("lists the open request with its missing window and a copyable text", async () => {
    const { app, stateStore } = await makeApp();
    const s = emptyState("c1");
    s.keyQuestions = [
      {
        id: "q_mail",
        question: "Did the attacker create a mailbox rule?",
        status: "unknown",
        answer: "",
        pointer: "",
        collect: {
          host: "alice@example.test",
          logSource: "mailbox rules",
          windowStart: "2026-11-02T08:00:00.000Z",
          windowEnd: "2026-11-02T18:00:00.000Z",
          issuedAfterImportSeq: 1,
        },
      },
    ];
    s.forensicTimeline = [row("2e1", "2026-11-02T08:00:00Z"), row("2e2", "2026-11-02T16:00:00Z")];
    await stateStore.save(s);

    const res = await request(app).get("/cases/c1/collect-requests");
    expect(res.status).toBe(200);
    expect(res.body.requests).toHaveLength(1);
    expect(res.body.requests[0]).toMatchObject({
      status: "partial",
      missingText: "16:00–18:00 UTC still missing",
    });
    expect(res.body.requests[0].copyText).toContain("alice@example.test");
  });

  it("404s an unknown case", async () => {
    const { app } = await makeApp();
    expect((await request(app).get("/cases/nope/collect-requests")).status).toBe(404);
  });
});
