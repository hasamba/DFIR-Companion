import { afterEach, describe, it, expect, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { BackupManager } from "../../src/storage/backupManager.js";
import { awaitActivityEntry } from "../helpers/activityLog.js";
import { createApp, buildRuntimePipeline, type AiStatusEvent } from "../../src/server.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { AIProvider, AnalyzeResult } from "../../src/providers/provider.js";
import { enableCaseAi } from "../helpers/enableCaseAi.js";
import { preSynthesisBackupEnabled } from "../../src/routes/preSynthesisBackup.js";

// #3696 — a pre-synthesis backup that could not be made was swallowed by `.catch(() => {})`: the
// synthesis ran with no rollback point and the analyst was never told. The status also read
// "synthesizing" for the whole backup, so a long backup looked like a slow AI call.

const ev: ForensicEvent = {
  id: "e1",
  timestamp: "2026-06-01T10:00:00.000Z",
  description: "event e1",
  severity: "Medium",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
};

class Provider implements AIProvider {
  readonly name = "scripted";
  readonly model = "mock-model";
  async analyze(): Promise<AnalyzeResult> {
    return {
      rawText: JSON.stringify({
        findings: [],
        iocs: [],
        mitreTechniques: [],
        attackerPath: "",
        summary: "s",
        forensicEvents: [],
        threadsOpened: [],
        threadsClosed: [],
        timelineNote: "",
      }),
    };
  }
}

async function makeApp(freeBytes: number) {
  const root = await mkdtemp(join(tmpdir(), "dfir-synth-backup-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const provider = new Provider();
  const pipeline = buildRuntimePipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const statuses: AiStatusEvent[] = [];
  const backupManager = new BackupManager(
    store,
    { retain: 24, preSynthRetain: 10, intervalMs: 0, maxBytes: 0 },
    { freeBytes: async () => freeBytes },
  );
  const app = createApp(store, {
    pipeline,
    stateStore,
    aiConfigured: true,
    activityLogStore: new ActivityLogStore(store),
    backupManager,
    onAiStatus: (_caseId, evt) => statuses.push(evt),
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  await enableCaseAi(store, "c1");
  await stateStore.save({ ...emptyState("c1"), forensicTimeline: [ev] });
  return { app, statuses, backupManager };
}

describe("pre-synthesis backup outcome is visible (#3696)", () => {
  it("a backup that cannot fit is reported, and the synthesis still runs", async () => {
    const { app, statuses } = await makeApp(1024);
    const res = await request(app).post("/cases/c1/synthesize").send({});
    expect(res.status).toBe(200);
    expect(res.body.backupWarning).toMatch(/not enough free disk space/);

    const entry = await awaitActivityEntry(app, "c1", "synthesis-backup-skipped");
    expect(entry.detail).toMatch(/^pre-synthesis backup skipped — not enough free disk space/);

    const phases = statuses.filter((s) => s.status === "analyzing").map((s) => s.phase);
    expect(phases.slice(0, 2)).toEqual(["backing-up", "synthesizing"]);
    const synth = statuses.find((s) => s.phase === "synthesizing");
    expect(synth?.detail).toMatch(/no backup \(not enough free disk space/);
  });

  it("a backup that succeeds adds no warning", async () => {
    const { app, statuses } = await makeApp(100 * 1024 ** 3);
    const res = await request(app).post("/cases/c1/synthesize").send({});
    expect(res.status).toBe(200);
    expect(res.body.backupWarning).toBeUndefined();
    await awaitActivityEntry(app, "c1", "synthesis");
    const log = await request(app).get("/cases/c1/activity-log");
    expect((log.body as { action: string }[]).some((e) => e.action === "synthesis-backup-skipped")).toBe(
      false,
    );
    expect(statuses.find((s) => s.phase === "backing-up")?.detail).toBe(
      "backing up the case before synthesis",
    );
    expect(statuses.find((s) => s.phase === "synthesizing")?.detail).toBe("synthesizing conclusions");
  });
});

describe("pre-synthesis backup switch", () => {
  const KEY = "DFIR_STATE_BACKUP_BEFORE_SYNTH";
  const PLENTY = 100 * 1024 ** 3;
  afterEach(() => vi.unstubAllEnvs());

  it("is on unless it is explicitly turned off", () => {
    for (const value of [undefined, "", "on", "1", "true", "typo"])
      expect(preSynthesisBackupEnabled({ [KEY]: value })).toBe(true);
    for (const value of ["off", " OFF ", "0", "false", "no"])
      expect(preSynthesisBackupEnabled({ [KEY]: value })).toBe(false);
  });

  it("off: synthesis runs with no backup, no backup status and no warning", async () => {
    const { app, statuses, backupManager } = await makeApp(PLENTY);
    vi.stubEnv(KEY, "off");
    const res = await request(app).post("/cases/c1/synthesize").send({});
    expect(res.status).toBe(200);
    expect(res.body.backupWarning).toBeUndefined();
    expect(await backupManager.listBackups("c1")).toEqual([]);
    const phases = statuses.filter((s) => s.status === "analyzing").map((s) => s.phase);
    expect(phases[0]).toBe("synthesizing");
    expect(phases).not.toContain("backing-up");
    await awaitActivityEntry(app, "c1", "synthesis");
    const log = await request(app).get("/cases/c1/activity-log");
    expect((log.body as { action: string }[]).map((e) => e.action)).not.toContain("synthesis-backup-skipped");
  });

  it("is read on each run, so turning it back on needs no restart", async () => {
    const { app, backupManager } = await makeApp(PLENTY);
    vi.stubEnv(KEY, "off");
    await request(app).post("/cases/c1/synthesize").send({});
    vi.stubEnv(KEY, "on");
    const res = await request(app).post("/cases/c1/synthesize").send({});
    expect(res.status).toBe(200);
    expect((await backupManager.listBackups("c1")).map((b) => b.trigger)).toEqual(["pre-synthesis"]);
  });
});
