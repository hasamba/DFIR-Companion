// #4168: with the Presidio analyzer down, Re-synthesize spent minutes on the pre-synthesis backup and
// the case load before it failed, and a second look promoted rows for a re-synthesis that could never
// finish. Both now stop first, and both report on the AI status pill, which carries the Retry and
// Continue without Presidio buttons.
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { describe, expect, it } from "vitest";
import type { PresidioClient } from "../../src/analysis/presidio.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { MockProvider } from "../../src/providers/provider.js";
import { buildRuntimePipeline, createApp, type AiStatusEvent } from "../../src/server.js";
import type { BackupManager } from "../../src/storage/backupManager.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { enableCaseAi } from "../helpers/enableCaseAi.js";

const ev = (id: string, timestamp: string, description: string): ForensicEvent => ({
  id,
  timestamp,
  description,
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});

const DELTA = JSON.stringify({
  findings: [],
  iocs: [],
  mitreTechniques: [],
  forensicEvents: [],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "",
  summary: "s",
  evidenceRequests: [{ keywords: ["rsync"], reason: "rows the prompt did not show" }],
});

async function harness() {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-preflight-route-")));
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  await enableCaseAi(store, "c1");
  const stateStore = new StateStore(store);
  await stateStore.save({
    ...emptyState("c1"),
    forensicTimeline: [
      ev("e1", "2026-05-20T09:00:00.000Z", "powershell -enc"),
      ev("e2", "2026-05-20T11:00:00.000Z", "net use"),
    ],
  });
  const superTimelineStore = new SuperTimelineStore(store);
  await superTimelineStore.append("c1", [
    ev("rawhit", "2026-05-20T10:00:00.000Z", "rsync -a /data archive.zip"),
  ]);

  const analyzer = { up: true };
  const client: PresidioClient = {
    analyze: async () => {
      if (!analyzer.up) throw new Error("fetch failed");
      return [];
    },
  };
  const provider = new MockProvider("mock", DELTA);
  const backups: string[] = [];
  const statuses: AiStatusEvent[] = [];
  const app = createApp(store, {
    pipeline: buildRuntimePipeline({
      provider,
      synthesisProvider: provider,
      stateStore,
      store,
      presidio: {
        client,
        healthClient: client,
        healthRetryMs: 1,
        url: "http://localhost:5002",
        minScore: 0.6,
      },
      imageLoader: async () => ({ base64: "A", mimeType: "image/webp" }),
    }),
    stateStore,
    superTimelineStore,
    aiConfigured: true,
    backupManager: {
      createBackup: async (_caseId: string, trigger: string) => void backups.push(trigger),
    } as unknown as BackupManager,
    onAiStatus: (_caseId, evt) => statuses.push(evt),
  });
  return { app, analyzer, backups, statuses, stateStore };
}

const NOT_REACHABLE = /^Presidio is not reachable at http:\/\/localhost:5002/;

describe("a run started with the Presidio analyzer down (#4168)", () => {
  it("Re-synthesize makes no backup and reports the error", async () => {
    const h = await harness();
    h.analyzer.up = false;
    const res = await request(h.app).post("/cases/c1/synthesize").send({});
    expect(res.status).toBe(500);
    expect(res.body.error).toMatch(NOT_REACHABLE);
    expect(h.backups).toEqual([]);
    expect(h.statuses.at(-1)).toMatchObject({ status: "error" });
    expect(h.statuses.at(-1)?.detail).toMatch(NOT_REACHABLE);
  });

  it("Re-synthesize still backs up first when the analyzer answers", async () => {
    const h = await harness();
    const res = await request(h.app).post("/cases/c1/synthesize").send({});
    expect(res.status).toBe(200);
    expect(h.backups).toEqual(["pre-synthesis"]);
  });

  it("a second look promotes nothing and puts the error on the AI status", async () => {
    const h = await harness();
    // One good run first, so the model's own evidence request gives the second look a row to promote.
    expect((await request(h.app).post("/cases/c1/synthesize").send({})).status).toBe(200);
    h.analyzer.up = false;
    h.statuses.length = 0;
    const res = await request(h.app).post("/cases/c1/second-look").send({});
    expect(res.status).toBe(500);
    expect(res.body.promoted).toBe(0);
    expect(h.statuses.map((s) => s.status)).toEqual(["error"]);
    expect(h.statuses[0].detail).toMatch(NOT_REACHABLE);
    const ids = (await h.stateStore.load("c1")).forensicTimeline.map((e) => e.id);
    expect(ids).not.toContain("rawhit");

    // The opt-out needs no AI, so it needs no analyzer.
    const promoteOnly = await request(h.app).post("/cases/c1/second-look").send({ resynthesize: false });
    expect(promoteOnly.status).toBe(200);
    expect(promoteOnly.body.promoted).toBe(1);
  });
});
