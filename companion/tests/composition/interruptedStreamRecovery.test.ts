// #3803: a streamed cloud import commits its record ledger per batch and merges its forensic rows once,
// at the end. A kill in between left the ledger holding every record as "seen" with no forensic row, so
// importing the same file again dropped every record as a duplicate: its High rows never appeared and
// nobody was told. The start-up sweep now forgets that import's ledger and tells the analyst.
// Synthetic: CloudTrail records of an example account, RFC 5737 address.
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { ImportUndoStore } from "../../src/analysis/importUndo.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { getServerLogger } from "../../src/logging/serverLogger.js";
import { createStreamInFlight } from "../../src/routes/cloudStreamInFlight.js";
import {
  forgetInterruptedStreams,
  forgetInterruptedStreamsOf,
} from "../../src/composition/interruptedStreamRecovery.js";
import type { RouteContext } from "../../src/routes/context.js";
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
  });
  if (create)
    await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const regrade = app.locals.regradeUngraded as () => Promise<void>;
  return { app, stateStore, importLock, activity, regrade };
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

const never = <T>(): Promise<T> => new Promise<T>(() => {});

describe("start-up recovery of a streamed import a restart cut off before its merge (#3803)", () => {
  it("forgets its ledger, tells the analyst, and the same file imported again keeps its rows", async () => {
    await mkdir(join(root, "a"), { recursive: true });
    await mkdir(join(root, "b"), { recursive: true });
    // The process is "killed" after the first batch's ledger committed, before the forensic merge.
    const kill = vi.spyOn(CloudRecordStore.prototype, "recordMembers").mockImplementation(never);
    const first = await boot(true);
    await postGzip(first, "a");
    await pollFor("the streamed import's ledger write", async () => (kill.mock.calls.length ? true : null));
    kill.mockRestore(); // the hung write stays hung: that process is gone

    const restarted = await boot();
    await restarted.regrade();
    expect(warn.mock.calls.some(([m]: unknown[]) => /before its rows were saved/.test(String(m)))).toBe(true);
    const lines = await restarted.activity.load("c1", { category: "import" });
    expect(lines.some((l) => /before its rows were saved/.test(l.detail) && l.detail.includes(FILE))).toBe(
      true,
    );

    await postGzip(restarted, "b");
    await pollFor("the re-import's merge", async () => ((await stopLoggingRows(restarted)) ? true : null));
    await restarted.importLock.runExclusive("c1", async () => undefined);
    expect(await stopLoggingRows(restarted)).toBe(1); // not 0: its record is no longer "seen"
  });
});

describe("forgetInterruptedStreams (#3803)", () => {
  it("forgets only an import whose rows never landed, and clears every entry", async () => {
    const cases = new CaseStore(join(root, "cases"));
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const stateStore = new StateStore(cases);
    const records = new CloudRecordStore(cases);
    const commit = (key: string, batch: string, label: string) =>
      records.commit("c1", [{ key, payloadHash: `h-${key}`, hashIdentified: false }], ["new"], batch, label);
    await commit("landed", "7.abcd1234", "0007_ct.json.gz");
    await commit("lost", "9.ef015678", "0009_ct.json.gz");
    await commit("other", "90.aaaa0000", "0009_ct.json.gz"); // another import's batch under that label
    const state = await stateStore.load("c1");
    await stateStore.save({
      ...state,
      timeline: [
        {
          timestamp: "2026-10-01T10:00:00Z",
          description: "AWS CloudTrail import: 1 event(s)",
          windowSequence: -1,
          sourceScreenshots: ["0007_ct.json.gz"],
        },
      ],
    });
    const marker = createStreamInFlight(cases);
    await marker.begin("c1", { label: "0007_ct.json.gz", idPrefix: "7" });
    await marker.begin("c1", { label: "0009_ct.json.gz", idPrefix: "9" });

    const result = await forgetInterruptedStreams({ cases, stateStore, cloudRecordStore: records }, "c1");
    expect(result).toEqual({ forgotten: [{ label: "0009_ct.json.gz", idPrefix: "9" }], unsettled: [] });
    const verdict = async (key: string) =>
      (await records.classify("c1", [{ key, payloadHash: `h-${key}`, hashIdentified: false }])).verdicts[0];
    expect(await verdict("lost")).toBe("new");
    expect(await verdict("landed")).toBe("duplicate");
    expect(await verdict("other")).toBe("duplicate");
    expect(await marker.list("c1")).toEqual([]);
  });
});

// Review of #3803: a ledger that cannot be read at start-up must not clear the entry. Before, the pass
// logged and resolved, the start-up hold released, and a retry dropped the cut-off rows as duplicates.
describe("an interrupted import whose ledger cannot be read at start-up (review of #3803)", () => {
  const LOST = { label: "0009_ct.json.gz", idPrefix: "9" };

  async function setUp() {
    const cases = new CaseStore(join(root, "cases"));
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const stateStore = new StateStore(cases);
    const records = new CloudRecordStore(cases);
    const activity = new ActivityLogStore(cases);
    await records.commit(
      "c1",
      [{ key: "lost", payloadHash: "h-lost", hashIdentified: false }],
      ["new"],
      "9.ef015678",
      LOST.label,
    );
    const marker = createStreamInFlight(cases);
    await marker.begin("c1", LOST);
    const verdict = async () =>
      (await records.classify("c1", [{ key: "lost", payloadHash: "h-lost", hashIdentified: false }]))
        .verdicts[0];
    const ctx = {
      store: cases,
      options: { stateStore, cloudRecordStore: records, activityLogStore: activity },
    } as unknown as RouteContext;
    const deps = { cases, stateStore, cloudRecordStore: records };
    return { deps, records, activity, marker, verdict, ctx };
  }

  it("keeps the entry when the ledger fails, and the next start forgets its batches", async () => {
    const s = await setUp();
    const fail = vi.spyOn(s.records, "claimBatches").mockRejectedValueOnce(new Error("EBUSY ledger"));
    const first = await forgetInterruptedStreams(s.deps, "c1");
    expect(first).toEqual({ forgotten: [], unsettled: [LOST] });
    expect(await s.marker.list("c1")).toEqual([LOST]); // still there for the next start
    expect(await s.verdict()).toBe("duplicate");
    fail.mockRestore();

    const next = await forgetInterruptedStreams(s.deps, "c1"); // the next start-up
    expect(next).toEqual({ forgotten: [LOST], unsettled: [] });
    expect(await s.marker.list("c1")).toEqual([]);
    expect(await s.verdict()).toBe("new"); // a retry imports the rows
  });

  it("retries once inside the start-up pass, so a transient failure still forgets the batches", async () => {
    const s = await setUp();
    vi.spyOn(s.records, "claimBatches").mockRejectedValueOnce(new Error("EBUSY ledger"));
    await forgetInterruptedStreamsOf(s.ctx, "c1");
    expect(await s.verdict()).toBe("new");
    expect(await s.marker.list("c1")).toEqual([]);
    const lines = await s.activity.load("c1", { category: "import" });
    expect(lines.some((l) => /before its rows were saved/.test(l.detail))).toBe(true);
  });

  it("tells the analyst to re-import after a restart when the retry fails too, and keeps the entry", async () => {
    const s = await setUp();
    vi.spyOn(s.records, "claimBatches").mockRejectedValue(new Error("EBUSY ledger"));
    await forgetInterruptedStreamsOf(s.ctx, "c1");
    expect(await s.marker.list("c1")).toEqual([LOST]);
    const could = (m: string) => /could not be checked/.test(m) && m.includes(LOST.label);
    expect(warn.mock.calls.some(([m]: unknown[]) => could(String(m)))).toBe(true);
    const lines = await s.activity.load("c1", { category: "import" });
    expect(lines.some((l) => could(l.detail) && /after a restart/.test(l.detail))).toBe(true);
  });
});
