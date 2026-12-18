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

async function makeApp(store: CaseStore, jobManager?: JobManager) {
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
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
