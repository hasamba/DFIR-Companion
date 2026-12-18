// #3816 — a SO-CRATES analysis whose verdicts become ready while the case is closed is held: nothing
// is fetched or imported, the job stays "processing" with a held phase, and no message is sent.
// Reopening the case resumes it. Synthetic data only.
import { describe, expect, it, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

vi.mock("../../src/integrations/socrates/socratesApi.js", () => ({
  checkStatus: vi.fn(async () => ({ status: "ready" })),
  fetchVerdicts: vi.fn(async () => ({ text: "{}" })),
}));

import { CaseStore } from "../../src/storage/caseStore.js";
import type { NotificationEvent } from "../../src/analysis/notifications.js";
import type { SocratesJob } from "../../src/integrations/socrates/socratesJobStore.js";
import type { ToolConfig } from "../../src/integrations/tools/toolConfig.js";
import { HELD_PHASE } from "../../src/integrations/socrates/socratesPoller.js";
import { createSocratesJobRunner } from "../../src/composition/socratesJobRunner.js";
import { checkStatus, fetchVerdicts } from "../../src/integrations/socrates/socratesApi.js";
import { pollFor } from "../helpers/poll.js";

const cfg = { baseUrl: "http://socrates.invalid", timeoutMs: 60_000 } as ToolConfig & { baseUrl: string };

type Ingest = () => Promise<{ addedEvents: number; addedIocs: number }>;

async function harness(existingRoot?: string, ingest?: Ingest) {
  const root = existingRoot ?? (await mkdtemp(join(tmpdir(), "dfir-socrates-closed-")));
  const store = new CaseStore(root);
  if (!existingRoot) await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const sent: NotificationEvent[] = [];
  let ingests = 0;
  const runner = createSocratesJobRunner({
    store,
    ingestStreamed: async () => {
      ingests++;
      return ingest ? ingest() : { addedEvents: 1, addedIocs: 0 };
    },
    socratesConfig: () => cfg,
    dispatchNotify: (e) => void sent.push(e),
  });
  return { runner, store, sent, root, ingests: () => ingests };
}

const job = (jobId: string, md5: string, over: Partial<SocratesJob> = {}): SocratesJob => ({
  jobId,
  md5,
  sourceName: "sample.pcap",
  status: "processing",
  startedAt: new Date().toISOString(),
  submissionId: "sub-1",
  ...over,
});

type H = Awaited<ReturnType<typeof harness>>;

async function launch(h: H, jobs: SocratesJob[]): Promise<void> {
  h.runner.openSubmission("c1", "sub-1", "sample.pcap");
  for (const j of jobs) {
    h.runner.reserve(j.jobId);
    await h.runner.jobs.upsert("c1", j);
    h.runner.launch("c1", j, cfg);
  }
  h.runner.sealSubmission("c1", "sub-1");
}

const rowOf = (h: H, jobId: string) => h.runner.jobs.get("c1", jobId);
const settle = () => new Promise((r) => setTimeout(r, 50));

describe("SO-CRATES verdicts while the case is closed (#3816)", () => {
  it("holds a job whose analysis is ready while the case is closed, then imports it on reopen", async () => {
    vi.mocked(fetchVerdicts).mockClear();
    const h = await harness();
    await h.store.setCaseStatus("c1", "closed");
    await launch(h, [job("j1", "good1")]);
    await pollFor("the held phase", async () => (await rowOf(h, "j1"))?.phase === HELD_PHASE || undefined);
    await settle();
    expect(h.ingests()).toBe(0);
    expect(fetchVerdicts).not.toHaveBeenCalled();
    expect((await rowOf(h, "j1"))?.status).toBe("processing");
    expect(h.sent).toHaveLength(0);

    await h.store.setCaseStatus("c1", "open");
    await h.runner.resumeForCase("c1");
    await pollFor("the import message", async () => h.sent[0]);
    await settle();
    expect(h.ingests()).toBe(1);
    expect((await rowOf(h, "j1"))?.status).toBe("imported");
    expect(h.sent).toHaveLength(1);
    expect(h.sent[0].title).toContain("Import finished");
  });

  it("a second reopen does not start a second poller", async () => {
    const h = await harness();
    await h.store.setCaseStatus("c1", "closed");
    await launch(h, [job("j1", "good1")]);
    await pollFor("the held phase", async () => (await rowOf(h, "j1"))?.phase === HELD_PHASE || undefined);
    await settle();
    await h.store.setCaseStatus("c1", "open");
    await Promise.all([h.runner.resumeForCase("c1"), h.runner.resumeForCase("c1")]);
    await pollFor("the import message", async () => h.sent[0]);
    await settle();
    expect(h.ingests()).toBe(1);
    expect(h.sent).toHaveLength(1);
  });

  it("a reopen that lands while the held phase is being written still imports the job once", async () => {
    const h = await harness();
    await h.store.setCaseStatus("c1", "closed");
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let writing = false;
    const real = h.runner.jobs.upsert.bind(h.runner.jobs);
    vi.spyOn(h.runner.jobs, "upsert").mockImplementation(async (cid, row) => {
      if (row.phase === HELD_PHASE && !writing) {
        writing = true;
        await gate;
      }
      return real(cid, row);
    });
    await launch(h, [job("j1", "good1")]);
    await pollFor("the held-phase write", async () => writing || undefined);
    // The poller still owns the job, so this reopen skips it.
    await h.store.setCaseStatus("c1", "open");
    await h.runner.resumeForCase("c1");
    release();
    await pollFor("the import message", async () => h.sent[0]);
    await settle();
    expect(h.ingests()).toBe(1);
    expect((await rowOf(h, "j1"))?.status).toBe("imported");
    expect(h.sent).toHaveLength(1);
  });

  it("resumeForCase does nothing while the case is still closed", async () => {
    const h = await harness();
    await h.store.setCaseStatus("c1", "closed");
    await h.runner.jobs.upsert("c1", job("j1", "good1"));
    vi.mocked(checkStatus).mockClear();
    await h.runner.resumeForCase("c1");
    await settle();
    expect(checkStatus).not.toHaveBeenCalled();
    expect(h.ingests()).toBe(0);
  });

  it("a running import finishes; a job queued behind it when the case closes is held", async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    let first = true;
    const h = await harness(undefined, async () => {
      if (first) {
        first = false;
        await gate;
      }
      return { addedEvents: 1, addedIocs: 0 };
    });
    await launch(h, [job("j1", "good1")]);
    await pollFor("the first ingest", async () => h.ingests() === 1 || undefined);
    await launch(h, [job("j2", "good2")]);
    await pollFor("j2 importing", async () => (await rowOf(h, "j2"))?.status === "importing" || undefined);
    await h.store.setCaseStatus("c1", "closed");
    release();
    await pollFor("j1 imported", async () => (await rowOf(h, "j1"))?.status === "imported" || undefined);
    await pollFor("j2 held", async () => (await rowOf(h, "j2"))?.phase === HELD_PHASE || undefined);
    await settle();
    expect(h.ingests()).toBe(1);
    expect((await rowOf(h, "j2"))?.status).toBe("processing");
  });

  it("startup recovery skips a closed case; reopening imports its job", async () => {
    const first = await harness();
    await first.store.setCaseStatus("c1", "closed");
    await first.runner.jobs.upsert("c1", job("j1", "good1"));
    const h = await harness(first.root);
    vi.mocked(checkStatus).mockClear();
    await h.runner.resumeAll();
    await settle();
    expect(checkStatus).not.toHaveBeenCalled();
    expect((await rowOf(h, "j1"))?.status).toBe("processing");

    await h.store.setCaseStatus("c1", "open");
    await h.runner.resumeForCase("c1");
    await pollFor("j1 imported", async () => (await rowOf(h, "j1"))?.status === "imported" || undefined);
    expect(h.ingests()).toBe(1);
  });

  it("an archived case holds the job rather than failing it", async () => {
    const h = await harness();
    const real = h.store.getCaseMeta.bind(h.store);
    vi.spyOn(h.store, "getCaseMeta").mockImplementation(async (id) => {
      const meta = await real(id);
      return meta ? { ...meta, status: "archived" } : meta;
    });
    await launch(h, [job("j1", "good1")]);
    await pollFor("the held phase", async () => (await rowOf(h, "j1"))?.phase === HELD_PHASE || undefined);
    await settle();
    expect(h.ingests()).toBe(0);
    expect((await rowOf(h, "j1"))?.status).toBe("processing");
    expect(h.sent).toHaveLength(0);
  });

  it("an open case imports as before", async () => {
    const h = await harness();
    await launch(h, [job("j1", "good1")]);
    await pollFor("the import message", async () => h.sent[0]);
    await settle();
    expect(h.ingests()).toBe(1);
    expect((await rowOf(h, "j1"))?.status).toBe("imported");
    expect(h.sent).toHaveLength(1);
  });
});
