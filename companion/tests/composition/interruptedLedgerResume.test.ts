// #4092: an Azure traffic analytics file import has one batch. The start-up rollback (#3778) takes its
// rows out, but the job still shows that batch as done, and Resume used to return at once: success, and
// the rows still missing. Synthetic rows (tests/helpers/azureTrafficFixtures.ts).
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";

// A few rows are enough to take the from-disk path a 32 MiB export takes.
vi.mock("../../src/analysis/cloudStreamLimits.js", async (orig) => ({
  ...(await orig<typeof import("../../src/analysis/cloudStreamLimits.js")>()),
  CLOUD_STREAM_MIN_BYTES: 10,
}));

import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { ImportUndoStore } from "../../src/analysis/importUndo.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { JobLedgerStore } from "../../src/analysis/jobLedgerStore.js";
import { getServerLogger } from "../../src/logging/serverLogger.js";
import { jsonl, netRow } from "../helpers/azureTrafficFixtures.js";
import { pollFor } from "../helpers/poll.js";

const FILE = "vnet-lab-traffic.jsonl";
// Four denied flows to four ports, plus the import's own coverage row.
const EXPORT = jsonl([1, 2, 3, 4].map((i) => netRow({ DestPort: 440 + i, FlowStatus: "Denied" })));
const ALL_ROWS = 5;

// Windows refuses to delete a database file (EBUSY) while a last write still has it open.
const REMOVE = { recursive: true, force: true, maxRetries: 10, retryDelay: 100 };

let root: string;
let source: string;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-interrupted-resume-"));
  source = await mkdtemp(join(tmpdir(), "dfir-interrupted-resume-src-"));
  await writeFile(join(source, FILE), EXPORT);
  vi.spyOn(getServerLogger(), "warn").mockImplementation(() => {});
});

afterEach(async () => {
  vi.restoreAllMocks();
  await rm(root, REMOVE);
  await rm(source, REMOVE);
});

/** One server process over the shared cases root. */
async function boot(create = false) {
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const pipeline = buildRuntimePipeline({
    stateStore,
    store: cases,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const jobManager = new JobManager({ ledger: new JobLedgerStore(cases) });
  await jobManager.ready();
  const app = createApp(cases, {
    jobManager,
    pipeline,
    stateStore,
    superTimelineStore: new SuperTimelineStore(cases),
    cloudRecordStore: new CloudRecordStore(cases),
    importUndoStore: new ImportUndoStore(cases),
    importLock: new ImportLock(),
  });
  if (create)
    await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const regrade = app.locals.regradeUngraded as () => Promise<void>;
  return { app, stateStore, jobManager, regrade };
}

type Booted = Awaited<ReturnType<typeof boot>>;

const rowCount = async (h: Booted) => (await h.stateStore.load("c1")).forensicTimeline.length;

async function importExport(h: Booted): Promise<void> {
  const res = await request(h.app)
    .post("/cases/c1/import-file")
    .send({ path: join(source, FILE), minSeverity: "Info" });
  expect(res.status, JSON.stringify(res.body)).toBe(202);
}

const succeeded = (h: Booted, count: number) =>
  pollFor("the import job", async () =>
    h.jobManager.list("c1").filter((j) => j.status === "succeeded").length >= count ? true : null,
  );

/** An import on a process "killed" at a ledger write, while its rows sit in the case. */
async function crashedImport(killedAt: "commit" | "recordMembers" | "after recordMembers"): Promise<void> {
  const method = killedAt === "commit" ? "commit" : "recordMembers";
  const original = CloudRecordStore.prototype.recordMembers;
  let reached = false;
  const kill = vi.spyOn(CloudRecordStore.prototype, method).mockImplementation(async function (
    this: CloudRecordStore,
    ...args: unknown[]
  ) {
    if (killedAt === "after recordMembers") await original.apply(this, args as Parameters<typeof original>);
    reached = true;
    return new Promise<never>(() => {}); // the hung write stays hung: that process is gone
  });
  await importExport(await boot(true));
  await pollFor("the crashed import's ledger write", async () => (reached ? true : null));
  kill.mockRestore();
}

async function resume(h: Booted): Promise<void> {
  const [job] = h.jobManager.list("c1");
  expect(job.status).toBe("interrupted");
  expect((await request(h.app).post(`/api/jobs/${job.id}/resume`)).status).toBe(202);
  await succeeded(h, 1);
}

describe("resume of a one-batch file import after a restart (#4092)", () => {
  it.each(["commit", "recordMembers"] as const)(
    "reads the file again when the rollback removed its rows (killed at %s)",
    async (killedAt) => {
      await crashedImport(killedAt);
      const restarted = await boot();
      await restarted.regrade();
      expect(await rowCount(restarted)).toBe(1); // only the coverage row is left

      await resume(restarted);
      expect(await rowCount(restarted)).toBe(ALL_ROWS);

      await importExport(restarted);
      await succeeded(restarted, 2);
      expect(await rowCount(restarted)).toBe(ALL_ROWS); // the ledger holds them now
    },
  );

  it("adds nothing when the import's ledger was already written", async () => {
    await crashedImport("after recordMembers");
    const restarted = await boot();
    await restarted.regrade();
    expect(await rowCount(restarted)).toBe(ALL_ROWS);

    await resume(restarted);
    expect(await rowCount(restarted)).toBe(ALL_ROWS);
  });
});
