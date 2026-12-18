import { describe, it, expect, vi } from "vitest";
import { mkdtemp, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { JobLedgerStore } from "../../src/analysis/jobLedgerStore.js";
import type { AIProvider } from "../../src/providers/provider.js";
import { POLL_TIMEOUT_MS, pollFor } from "../helpers/poll.js";

// #3839: a SIEM webhook's 202 is a promise that the alert is kept. It used to go out before the
// evidence was written and with no resumable job behind it, so a restart inside the import window
// lost the alert, or left a stored file nothing would ever process. /push now follows /import:
// evidence on disk, a durable resumable "import" job, and only then the 202.

const THOR_EVENT = {
  time: "2026-06-13T21:18:18Z",
  hostname: "WIN11",
  level: "Alert",
  module: "Filescan",
  message: "Malware file found",
  file: "C:\\Tools\\mimikatz.exe",
  sha256: "4813e753f6f9bfa5c5de0edbb8dd3cc7f1fa51714097d3144d44e5e89dbd33ef",
};

async function makeApp(store: CaseStore, jobManager?: JobManager, provider?: AIProvider) {
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, {
    pipeline,
    stateStore,
    importMetaStore: new ImportMetaStore(store),
    pushToken: "secret",
    ...(jobManager ? { jobManager } : {}),
  });
  return { app, stateStore };
}

async function newCase(): Promise<CaseStore> {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-push-durable-")));
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return store;
}

const push = (app: Parameters<typeof request>[0]) =>
  request(app)
    .post("/cases/c1/push")
    .set("X-DFIR-Key", "secret")
    .send({ source: "siem-webhook", events: [THOR_EVENT] });

describe("POST /cases/:id/push — the 202 waits for the evidence (#3839)", () => {
  it("does not answer until the evidence is saved, then lists a resumable import job", async () => {
    const store = await newCase();
    const ledger = new JobLedgerStore(store);
    const jobManager = new JobManager({ ledger });
    await jobManager.ready();
    const { app } = await makeApp(store, jobManager);

    let releaseSave!: () => void;
    const saveGate = new Promise<void>((resolve) => (releaseSave = resolve));
    const realSave = store.saveImport.bind(store);
    vi.spyOn(store, "saveImport").mockImplementation(async (...args) => {
      await saveGate;
      return realSave(...args);
    });

    let answered = false;
    const pending = push(app).then((res) => {
      answered = true;
      return res;
    });
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(answered).toBe(false); // RED before the fix: the 202 went out before the save

    releaseSave();
    const res = await pending;
    expect(res.status).toBe(202);
    expect(res.body).toMatchObject({ accepted: true, kind: "thor", source: "siem-webhook" });
    const stored = await readdir(store.importsDir("c1"));
    expect(stored.some((name) => name.startsWith("0001_"))).toBe(true);
    const jobs = jobManager.list("c1").filter((job) => job.kind === "import");
    expect(jobs).toHaveLength(1);
    expect(jobs[0]).toMatchObject({ resumable: true });
  });

  it("answers 500 rather than 202 when the evidence cannot be saved", async () => {
    const store = await newCase();
    const { app } = await makeApp(store);
    vi.spyOn(store, "saveImport").mockRejectedValue(new Error("disk full"));
    const res = await push(app);
    expect(res.status).toBe(500);
    expect(res.body.accepted).toBeUndefined();
  });

  it(
    "a push interrupted by a restart comes back as an import the analyst can resume",
    async () => {
      const store = await newCase();
      const ledger = new JobLedgerStore(store);
      const first = new JobManager({ ledger });
      await first.ready();
      // Another job holds the case's only slot, so the push is stored and queued but never processed.
      const blocker = first.register({ caseId: "c1", kind: "deep-pass", resumable: false });
      await blocker.ready;
      const { app: firstApp } = await makeApp(store, first);
      const res = await push(firstApp);
      expect(res.status).toBe(202);
      const queued = first.list("c1").find((job) => job.kind === "import");
      expect(queued?.status).toBe("queued");
      const jobId = queued!.id;

      // Restart: a new manager on the same ledger, the old process gone.
      const restarted = new JobManager({ ledger });
      await restarted.ready();
      expect(restarted.get(jobId)).toMatchObject({ kind: "import", status: "interrupted" });
      const { app, stateStore } = await makeApp(store, restarted);

      const resumed = await request(app).post(`/api/jobs/${jobId}/resume`);
      expect(resumed.status).toBe(202);
      await pollFor("resumed push import landing", async () =>
        restarted.get(jobId)?.status === "succeeded" ? true : undefined,
      );
      const state = await stateStore.load("c1");
      expect(state.forensicTimeline.some((e) => /mimikatz/i.test(JSON.stringify(e)))).toBe(true);
    },
    POLL_TIMEOUT_MS * 2,
  );
});

// #3859: a resumed CSV push re-extracted every row. The push path never checkpointed its item
// cursor, so the job stayed at row 0 and a resume re-sent the batches already committed — and a
// model that words an event differently on the second pass left both copies in the timeline.
const EMPTY_ANALYSIS = {
  findings: [],
  iocs: [],
  mitreTechniques: [],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "",
  summary: "ok",
};

/** 120 rows: three CSV batches of 50 / 50 / 20. */
function csvRows(rows: number): string {
  const lines = ["Timestamp,Host,CommandLine"];
  for (let i = 0; i < rows; i++) {
    const mm = String(i % 60).padStart(2, "0");
    lines.push(`2026-05-28T10:${mm}:${mm}Z,WKS-01,"ROW${String(i).padStart(5, "0")} powershell -enc AAAA"`);
  }
  return `${lines.join("\n")}\n`;
}

/** One High event per row it is sent. `hangOn` is the CSV call that never returns (the process dies). */
function rowModel(opts: { hangOn?: number; reword?: boolean } = {}) {
  let calls = 0;
  const batches: number[] = [];
  const provider = {
    name: "mock",
    model: "m",
    async analyze(req: { userPrompt: string }) {
      if (!/CSV ARTIFACT ROWS/.test(req.userPrompt)) return { rawText: JSON.stringify(EMPTY_ANALYSIS) };
      const rows = [...new Set([...req.userPrompt.matchAll(/(ROW\d{5}) powershell -enc/g)].map((m) => m[1]))];
      calls++;
      batches.push(rows.length);
      if (opts.hangOn === calls) await new Promise(() => undefined);
      const forensicEvents = rows.map((row, i) => {
        const mm = String(Number(row.slice(3)) % 60).padStart(2, "0");
        return {
          id: `e${i + 1}`,
          timestamp: `2026-05-28T10:${mm}:${mm}Z`,
          description: opts.reword
            ? `Encoded PowerShell command executed on host WKS-01 (${row})`
            : `${row} encoded PowerShell launched on WKS-01`,
          severity: "High",
          asset: "WKS-01",
        };
      });
      return { rawText: JSON.stringify({ ...EMPTY_ANALYSIS, forensicEvents }) };
    },
  } as unknown as AIProvider;
  return { provider, batches };
}

describe("POST /cases/:id/push — a resumed CSV push picks up where it stopped (#3859)", () => {
  it(
    "re-sends only the uncommitted batch and leaves no duplicate rows",
    async () => {
      const store = await newCase();
      const ledger = new JobLedgerStore(store);
      const first = new JobManager({ ledger });
      await first.ready();
      const before = rowModel({ hangOn: 3 });
      const { app: firstApp, stateStore } = await makeApp(store, first, before.provider);
      expect((await request(firstApp).post("/cases/c1/ai-control").send({ enabled: true })).status).toBe(200);
      const res = await request(firstApp)
        .post("/cases/c1/push")
        .set("X-DFIR-Key", "secret")
        .send({ source: "siem", csv: csvRows(120) });
      expect(res.status).toBe(202);
      const jobId = first.list("c1").find((job) => job.kind === "import")!.id;
      // Batches 1 and 2 committed, batch 3 in flight with a model that never answers.
      await pollFor("two batches committed and checkpointed", async () => {
        const state = await stateStore.load("c1");
        return state.forensicTimeline.length >= 100 && before.batches.length >= 3 ? true : undefined;
      });
      await pollFor("the item cursor checkpointed past row 0", async () => {
        const cursor = first.get(jobId)?.lastCheckpoint?.cursor as { itemsDone?: number } | undefined;
        return (cursor?.itemsDone ?? 0) >= 100 ? true : undefined;
      });

      const restarted = new JobManager({ ledger });
      await restarted.ready();
      const after = rowModel({ reword: true });
      const { app, stateStore: reloaded } = await makeApp(store, restarted, after.provider);
      expect((await request(app).post(`/api/jobs/${jobId}/resume`)).status).toBe(202);
      await pollFor("resumed push import settled", async () => {
        const status = restarted.get(jobId)?.status;
        return status === "succeeded" || status === "failed" ? status : undefined;
      });
      expect(restarted.get(jobId)?.status).toBe("succeeded");
      expect(after.batches).toEqual([20]); // only the batch that never committed

      const perRow = new Map<string, number>();
      for (const e of (await reloaded.load("c1")).forensicTimeline) {
        const row = /ROW\d{5}/.exec(e.description)?.[0];
        if (row) perRow.set(row, (perRow.get(row) ?? 0) + 1);
      }
      expect(perRow.size).toBe(120);
      expect([...perRow.values()].filter((n) => n > 1)).toEqual([]);
    },
    POLL_TIMEOUT_MS * 3,
  );
});
