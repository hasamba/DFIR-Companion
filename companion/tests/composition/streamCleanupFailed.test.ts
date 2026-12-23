// #4071: a failed streamed import switches its "seen" records off again. When that step itself fails (a
// full disk), the analyst is told, the marker stays for the next start, and a re-import reads the records.
// Synthetic: CloudTrail records of an example account, RFC 5737 address.
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore, INVESTIGATION_DB_FILENAME } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";
import { ImportUndoStore } from "../../src/analysis/importUndo.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { getServerLogger } from "../../src/logging/serverLogger.js";
import { createStreamInFlight } from "../../src/routes/cloudStreamInFlight.js";
import { runDiskImport } from "../../src/routes/importCloudStream.js";
import { pollFor } from "../helpers/poll.js";

const FILE = "123456789012_CloudTrail_us-east-1_20261001T1000Z_EXAMPLE.json.gz";

let root: string;
let warn: ReturnType<typeof vi.spyOn>;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-interrupted-stream-"));
  warn = vi.spyOn(getServerLogger(), "warn").mockImplementation(() => {});
});

afterEach(async () => {
  vi.restoreAllMocks();
  await rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

const record = (i: number, eventName: string) => ({
  eventVersion: "1.09",
  userIdentity: {
    type: "IAMUser",
    arn: `arn:aws:iam::123456789012:user/ops${i}`,
    accountId: "123456789012",
    userName: `ops${i}`,
  },
  eventTime: "2026-10-01T10:00:00Z",
  eventSource: eventName === "StopLogging" ? "cloudtrail.amazonaws.com" : "iam.amazonaws.com",
  eventName,
  awsRegion: "us-east-1",
  sourceIPAddress: "198.51.100.7",
  eventID: `00000000-0000-4000-b000-${String(i).padStart(12, "0")}`,
  eventType: "AwsApiCall",
});

async function boot(create = false) {
  const cases = new CaseStore(join(root, "cases"));
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  const activity = new ActivityLogStore(cases);
  const importLock = new ImportLock();
  const statuses: string[] = [];
  const pipeline = buildRuntimePipeline({
    stateStore,
    store: cases,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(cases, {
    pipeline,
    stateStore,
    superTimelineStore,
    cloudRecordStore: new CloudRecordStore(cases),
    importUndoStore: new ImportUndoStore(cases),
    importLock,
    activityLogStore: activity,
    onAiStatus: (_caseId, s) => void (s.status === "error" && statuses.push(String(s.detail))),
  });
  if (create)
    await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const regrade = app.locals.regradeUngraded as () => Promise<void>;
  return { app, cases, statuses, stateStore, importLock, activity, regrade };
}

type Booted = Awaited<ReturnType<typeof boot>>;

async function postGzip(h: Booted, dir: string): Promise<void> {
  const path = join(root, dir, FILE);
  await writeFile(
    path,
    gzipSync(JSON.stringify({ Records: [record(1, "StopLogging"), record(2, "ListUsers")] })),
  );
  const res = await request(h.app).post("/cases/c1/import-file").send({ path });
  expect(res.status, JSON.stringify(res.body)).toBe(202);
}

const stopLoggingRows = async (h: Booted) =>
  (await h.stateStore.load("c1")).forensicTimeline.filter((e) => e.description.includes("StopLogging"))
    .length;

const fullDisk = () => new Error("database or disk is full");

const marker = (h: Booted) => createStreamInFlight(h.cases).list("c1");

const inactiveBatches = (h: Booted) =>
  caseSqliteWorker.request<string[]>({
    op: "cloudInactiveBatches",
    dbPath: join(h.cases.stateDir("c1"), INVESTIGATION_DB_FILENAME),
  });

const notices = async (h: Booted) =>
  (await h.activity.load("c1", { category: "import" })).filter((l) => /duplicate list/.test(l.detail));

/** An import that fails after its first batch's ledger commit, with the switch-off failing too. */
async function failedImport(cause: Error = fullDisk()): Promise<Booted> {
  await mkdir(join(root, "a"), { recursive: true });
  await mkdir(join(root, "b"), { recursive: true });
  const members = vi.spyOn(CloudRecordStore.prototype, "recordMembers").mockRejectedValue(cause);
  const forget = vi.spyOn(CloudRecordStore.prototype, "setBatchesActive").mockRejectedValue(fullDisk());
  const h = await boot(true);
  await postGzip(h, "a");
  await pollFor("the failed import's notice", async () => ((await notices(h)).length ? true : null));
  await h.importLock.runExclusive("c1", async () => undefined);
  members.mockRestore();
  forget.mockRestore();
  return h;
}

describe("a failed streamed import whose cleanup fails too (#4071)", () => {
  it("tells the analyst, and the same file imported again at once keeps its rows", async () => {
    const h = await failedImport();
    expect(h.statuses.join("\n")).toMatch(/duplicate list/); // on the import's own error
    expect((await notices(h))[0]).toMatchObject({ outcome: "error" });
    expect((await notices(h))[0].detail).toContain(FILE);
    expect(warn.mock.calls.some(([m]: unknown[]) => /duplicate list/.test(String(m)))).toBe(true);
    expect((await marker(h))[0].batches).toHaveLength(1);

    await postGzip(h, "b");
    await pollFor("the re-import's merge", async () => ((await stopLoggingRows(h)) ? true : null));
    await h.importLock.runExclusive("c1", async () => undefined);
    expect(await stopLoggingRows(h)).toBe(1);
  });

  it("refuses the re-import, visibly, while the records still cannot be switched off", async () => {
    const h = await failedImport();
    const forget = vi.spyOn(CloudRecordStore.prototype, "setBatchesActive").mockRejectedValue(fullDisk());
    await postGzip(h, "b");
    await pollFor("the refused re-import", async () =>
      h.statuses.some((m) => /still on the duplicate list/.test(m)) ? true : null,
    );
    await h.importLock.runExclusive("c1", async () => undefined);
    forget.mockRestore();
    expect(await stopLoggingRows(h)).toBe(0);
    expect((await h.stateStore.load("c1")).timeline).toHaveLength(0); // never "imported, 0 rows"
  });

  it("switches the records off at the next start, and the file then imports with its rows", async () => {
    await failedImport();
    const restarted = await boot();
    await restarted.regrade();
    expect(await inactiveBatches(restarted)).toHaveLength(1); // saved, not only remembered
    expect(await marker(restarted)).toHaveLength(0);
    await postGzip(restarted, "b");
    await pollFor("the re-import's merge", async () => ((await stopLoggingRows(restarted)) ? true : null));
    await restarted.importLock.runExclusive("c1", async () => undefined);
    expect(await stopLoggingRows(restarted)).toBe(1);
  });

  it("tells the analyst when the import was cancelled", async () => {
    const cancelled = Object.assign(new Error("import cancelled"), { name: "AbortError" });
    const h = await failedImport(cancelled);
    expect(await notices(h)).toHaveLength(1);
    expect((await marker(h))[0].batches).toHaveLength(1);
  });

  it("marks a collection page before it imports, so a failed cleanup is not lost with the disk full", async () => {
    const cases = new CaseStore(join(root, "cases"));
    await boot(true);
    const during: unknown[] = [];
    const pipeline = {
      importCloudFile: async () => {
        during.push(...(await createStreamInFlight(cases).list("c1")));
        throw fullDisk();
      },
    };
    const ctx = { store: cases, serverLogger: getServerLogger(), options: { pipeline } };
    const base = { label: "evidence/cloud/c/p1.jsonl", idPrefix: "col1", importedAt: "", coverageGroup: "g" };
    await expect(
      runDiskImport(ctx as never, "aws", "c1", join(root, "p1.jsonl"), "p1.jsonl", base),
    ).rejects.toThrow("full");
    expect(during).toEqual([{ label: base.label, idPrefix: base.idPrefix }]);
  });

  it("keeps the failed attempt's entry when a retry under the same name begins and ends", async () => {
    const h = await boot(true);
    const inFlight = createStreamInFlight(h.cases);
    const entry = { label: "x (0001_a.json.gz)", idPrefix: "imp1" };
    await inFlight.begin("c1", entry);
    await inFlight.hold("c1", { ...entry, batches: ["imp1.aaaa"] });
    await inFlight.begin("c1", entry);
    await inFlight.end("c1", entry);
    expect(await marker(h)).toEqual([{ ...entry, batches: ["imp1.aaaa"] }]);
  });
});
