import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { ImportUndoStore } from "../../src/analysis/importUndo.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { pollFor, POLL_TIMEOUT_MS } from "../helpers/poll.js";

// #3371: a dedicated import cancelled after its record-ledger batch committed, whose rows read like
// rows the case already holds (same time, same text — the #3370 shape), used to end as "cancelled
// before it wrote anything" with no undo step, so its batch stayed active for good. It now keeps an
// undo step like any partial import, and Undo forgets the batch. Synthetic: RFC 5737 addresses.

const ISO = "2026-03-01T10:00:00Z";
const trail = (eventID: string) =>
  JSON.stringify({
    Records: [
      {
        eventTime: ISO,
        eventID,
        eventName: "DeleteTrail",
        eventSource: "cloudtrail.amazonaws.com",
        recipientAccountId: "111122223333",
        userIdentity: { type: "IAMUser", userName: "mallory" },
        sourceIPAddress: "198.51.100.7",
        awsRegion: "us-east-1",
        requestParameters: { name: "org-trail" },
      },
    ],
  });

type ImportAws = ReturnType<typeof buildRuntimePipeline>["importAws"];

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-3371-"));
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const records = new CloudRecordStore(cases);
  const importLock = new ImportLock();
  const jobManager = new JobManager();
  const pipeline = buildRuntimePipeline({
    stateStore,
    store: cases,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(cases, {
    pipeline,
    stateStore,
    superTimelineStore: new SuperTimelineStore(cases),
    cloudRecordStore: records,
    importMetaStore: new ImportMetaStore(cases),
    importUndoStore: new ImportUndoStore(cases),
    importLock,
    jobManager,
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  // The real importer (merge, then ledger commit), held once it returns until the test opens `after`.
  const real: ImportAws = pipeline.importAws.bind(pipeline);
  const gates = { after: Promise.resolve(), returned: 0 };
  pipeline.importAws = async (...args: Parameters<ImportAws>) => {
    const state = await real(...args);
    gates.returned++;
    await gates.after;
    return state;
  };
  return { app, stateStore, records, importLock, jobManager, gates };
}

type Harness = Awaited<ReturnType<typeof makeApp>>;

const idle = (h: Harness) => h.importLock.runExclusive("c1", async () => undefined);
const importJob = (h: Harness, file: string) =>
  h.jobManager.list("c1").find((j) => j.kind === "import" && (j.label ?? "").endsWith(file));
const topUndo = async (h: Harness) =>
  ((await request(h.app).get("/cases/c1/import/undo-stack")).body.nextUndo?.label ?? undefined) as
    string | undefined;

async function importAws(h: Harness, text: string, filename: string) {
  const res = await request(h.app).post("/cases/c1/import-aws").send({ text, filename });
  expect(res.status, JSON.stringify(res.body)).toBe(202);
  return res.body as { file: string; duplicates?: number };
}

async function awaitImportEnd(h: Harness, file: string) {
  await pollFor(`the import of ${file} to end`, async () => {
    const j = importJob(h, file);
    return j && ["succeeded", "failed", "cancelled"].includes(j.status) ? j : undefined;
  });
  await idle(h);
}

describe("a cancel after the record-ledger commit (#3371)", () => {
  it(
    "keeps an undo step for the batch; Undo forgets it so a re-import is not skipped",
    async () => {
      const h = await makeApp();
      await importAws(h, trail("e0000000-0000-4000-8000-000000000001"), "trail-a.json");
      await awaitImportEnd(h, "trail-a.json");
      const forensicBefore = (await h.stateStore.load("c1")).forensicTimeline.length;

      // Same time and text, a different record (new eventID): held after merge + ledger commit.
      const after = { open: () => {} };
      h.gates.after = new Promise<void>((r) => (after.open = r));
      const fileB = trail("e0000000-0000-4000-8000-000000000002");
      const b = await importAws(h, fileB, "trail-b.json");
      const running = await pollFor("the second import to merge and commit", async () => {
        const j = importJob(h, "trail-b.json");
        return h.gates.returned === 2 && j?.status === "running" ? j : undefined;
      });
      expect((await h.jobManager.cancel(running.id)).ok).toBe(true);
      after.open();
      await awaitImportEnd(h, "trail-b.json");
      expect(importJob(h, "trail-b.json")?.status).toBe("cancelled");

      const label = `aws (${b.file})`;
      expect(await h.records.claimBatches("c1", label)).toHaveLength(1);
      // Its row merged into the one it reads like: the time+text diff sees nothing, yet the case
      // changed (the row now names B as a source) and B's batch is committed.
      const merged = (await h.stateStore.load("c1")).forensicTimeline;
      expect(merged).toHaveLength(forensicBefore);
      expect(merged.some((e) => (e.sourceScreenshots ?? []).includes(b.file))).toBe(true);
      // Its batch has its own undo step, not the import before it.
      expect(await topUndo(h)).toBe(label);

      const res = await request(h.app).post("/cases/c1/import/undo").send({});
      expect(res.status, JSON.stringify(res.body)).toBe(200);
      expect(await topUndo(h)).toMatch(/trail-a\.json\)$/);
      const undone = (await h.stateStore.load("c1")).forensicTimeline;
      expect(undone.some((e) => (e.sourceScreenshots ?? []).includes(b.file))).toBe(false);

      // The forgotten batch no longer marks its record seen: importing it again is not skipped.
      h.gates.after = Promise.resolve();
      const again = await importAws(h, fileB, "trail-b-again.json");
      expect(again.duplicates ?? 0).toBe(0);
      await awaitImportEnd(h, "trail-b-again.json");
    },
    POLL_TIMEOUT_MS * 3,
  );
});
