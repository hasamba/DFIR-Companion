/**
 * #3356 — a Velociraptor offline collection zip imported from its path on the server
 * (POST import-file), end to end through createApp with the real batched importer:
 *
 * - the plain and the encrypted collection are recognised on this route too (the password in the
 *   X-Collection-Password header), the host read from the collection's metadata;
 * - a result file over the drop folder's in-memory cap (DFIR_DROP_MAX_BYTES) is streamed from a
 *   staged copy instead of refused: every row lands, forensic or super-timeline only.
 *
 * Synthetic zips built at runtime (tests/helpers/offlineCollectionZip.ts).
 */
import { afterEach, describe, expect, it } from "vitest";
import { mkdtemp, readdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { buildBulkImportSink } from "../../src/composition/bulkImportSink.js";
import type { CollectorBuildSecret } from "../../src/analysis/ingest/collectorBuildMatch.js";
import { encryptedCollection, HOST, plainCollection } from "../helpers/offlineCollectionZip.js";

async function makeApp(builds: CollectorBuildSecret[] = []) {
  const root = await mkdtemp(join(tmpdir(), "dfir-offline-path-"));
  const store = new CaseStore(join(root, "cases"));
  const stateStore = new StateStore(store);
  const superTimelineStore = new SuperTimelineStore(store);
  const bulkImportSink = buildBulkImportSink({ stateStore, superTimelineStore, log: () => {} })!;
  const pipeline = buildRuntimePipeline({
    provider: undefined,
    synthesisProvider: undefined,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    bulkImportSink,
  });
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const jobManager = new JobManager();
  const activityLogStore = new ActivityLogStore(store);
  const app = createApp(store, {
    pipeline,
    stateStore,
    superTimelineStore,
    bulkImportSink,
    jobManager,
    activityLogStore,
    collectorBuildSecrets: async () => builds,
  });
  return { app, root, store, stateStore, superTimelineStore, jobManager, activityLogStore };
}

async function waitFor<T>(fn: () => Promise<T | null | undefined>, ms = 20000): Promise<T> {
  const until = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > until) throw new Error("timed out");
    await new Promise((r) => setTimeout(r, 50));
  }
}

const importFile = (
  app: Parameters<typeof request>[0],
  path: string,
  headers: Record<string, string> = {},
) => {
  let r = request(app).post("/cases/c1/import-file");
  for (const [k, v] of Object.entries(headers)) r = r.set(k, v);
  return r.send({ path });
};

/** The job of the import: succeeded or failed, once settled. */
const settledJob = (jobManager: JobManager) => async () =>
  jobManager.list("c1").find((j) => j.status === "succeeded" || j.status === "failed");

const pslistSeen = (stateStore: StateStore) => async () => {
  const s = await stateStore.load("c1");
  return s.forensicTimeline.some((e) => /powershell|cmd\.exe/i.test(e.description)) ? s : null;
};

afterEach(() => {
  delete process.env.DFIR_DROP_MAX_BYTES;
});

describe("POST import-file with an offline collection zip (#3356 claim 1)", () => {
  it("imports a plain collection from its path, host from client_info.json", async () => {
    const { app, root, stateStore } = await makeApp();
    const path = join(root, "Collection-HOST-A.zip");
    await writeFile(path, plainCollection());
    const res = await importFile(app, path);
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    expect(res.body).toMatchObject({ kind: "velociraptor-offline-collection", host: HOST });
    const s = await waitFor(pslistSeen(stateStore));
    expect(s.forensicTimeline.some((e) => /HOST-A/i.test(String(e.asset ?? "")))).toBe(true);
  });

  it("an encrypted collection asks for the password, then imports with the header", async () => {
    const { app, root, store, stateStore } = await makeApp();
    const path = join(root, "Collection-HOST-A.zip");
    await writeFile(path, encryptedCollection(plainCollection(), "pw-typed"));
    const asked = await importFile(app, path);
    expect(asked.status).toBe(422);
    expect(asked.body.needsPassword).toBe(true);
    expect(await readdir(store.importsDir("c1")).catch(() => [])).toEqual([]);
    const ok = await importFile(app, path, { "x-collection-password": "pw-typed" });
    expect(ok.status, JSON.stringify(ok.body)).toBe(202);
    await waitFor(pslistSeen(stateStore));
  });

  it("importing the same zip again logs 'already imported — nothing new', not a second import (#3367)", async () => {
    const { app, root, jobManager, activityLogStore } = await makeApp();
    const path = join(root, "Collection-HOST-A.zip");
    await writeFile(path, plainCollection());
    const settled = (n: number) => async () =>
      jobManager.list("c1").filter((j) => j.status === "succeeded" || j.status === "failed").length >= n;
    expect((await importFile(app, path)).status).toBe(202);
    await waitFor(settled(1));
    expect((await importFile(app, path)).status).toBe(202);
    await waitFor(settled(2));
    const entries = await activityLogStore.load("c1", { category: "import" });
    expect(entries.length).toBe(2);
    const fresh = entries.filter((e) => !e.detail.includes("already imported"));
    const again = entries.filter((e) => e.detail.includes("already imported — nothing new"));
    expect(fresh.length).toBe(1);
    expect(fresh[0].detail).toMatch(/\d+ of \d+ artifact result file\(s\) imported/);
    expect(again.length).toBe(1);
    expect(again[0].detail).toMatch(/\(\d+ result file\(s\) already in the case\)/);
    expect(again[0].detail).not.toMatch(/\d+ of \d+ artifact result file\(s\) imported/);
    expect(again[0].outcome).toBe("success");
  }, 60_000);
});

describe("a result file over DFIR_DROP_MAX_BYTES is streamed (#3356 claim 2)", () => {
  const ROWS = 40;
  const mft = Array.from({ length: ROWS }, (_, i) => ({
    EntryNumber: 5000 + i,
    OSPath: `C:\\Users\\analyst\\AppData\\Local\\Temp\\synthetic-${i}.tmp`,
    FileName: `synthetic-${i}.tmp`,
    FileSize: 1024 + i,
    Created0x10: new Date(Date.UTC(2026, 10, 1, 9, 0, i)).toISOString(),
  }));
  const big = mft.map((r) => JSON.stringify(r)).join("\n") + "\n";
  const collection = (): Buffer =>
    plainCollection({
      artifacts: ["Windows.NTFS.MFT"],
      results: { "Windows.NTFS.MFT": big },
    });
  const superRows = async (store: SuperTimelineStore) =>
    (await store.query("c1", { offset: 0, limit: 500 })).events.filter((e) =>
      /synthetic-\d+\.tmp/.test(`${e.description} ${e.path ?? ""}`),
    );

  it("imports every row of a forensic collection instead of refusing the file", async () => {
    process.env.DFIR_DROP_MAX_BYTES = "1024";
    expect(big.length).toBeGreaterThan(1024);
    const { app, root, superTimelineStore, jobManager, activityLogStore } = await makeApp();
    const path = join(root, "Collection-HOST-A.zip");
    await writeFile(path, collection());
    const res = await importFile(app, path);
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    const job = await waitFor(settledJob(jobManager));
    expect(job.status, JSON.stringify(job)).toBe("succeeded");
    const rows = await superRows(superTimelineStore);
    // The forensic mapping groups look-alike rows (`count`): every row is still represented.
    expect(rows.reduce((n, e) => n + (e.count ?? 1), 0)).toBe(ROWS);
    expect(
      rows.every((e) => e.sourceScreenshots?.[0] === "Collection-HOST-A.zip:results/Windows.NTFS.MFT.json"),
    ).toBe(true);
    // Nothing of the staged copy is left behind.
    expect(
      (await readdir(join(root, "cases", ".export-staging")).catch(() => [])).filter((n) => n !== ".sweep"),
    ).toEqual([]);
    // #3357: the import leaves one "import" activity entry; a plain zip names no collector build.
    const entries = await activityLogStore.load("c1", { category: "import" });
    expect(entries.length).toBe(1);
    expect(entries[0]).toMatchObject({ action: "import", outcome: "success" });
    expect(entries[0].detail).toContain("1 of 1 artifact result file(s) imported");
    expect(entries[0].targetId).toBeUndefined();
  }, 60_000);

  it("a super-timeline-only build's collection lands in the super-timeline only, with stable ids", async () => {
    process.env.DFIR_DROP_MAX_BYTES = "1024";
    const build: CollectorBuildSecret = {
      buildId: "abcdef0123456789",
      password: "auto-pw",
      artifacts: ["Windows.NTFS.MFT"],
      superTimelineOnly: true,
      bundleId: "super-timeline-triage",
    };
    const { app, root, stateStore, superTimelineStore, jobManager, activityLogStore } = await makeApp([
      build,
    ]);
    const path = join(root, "Collection-HOST-A-cabcdef01.zip");
    await writeFile(path, encryptedCollection(collection(), "auto-pw"));
    const res = await importFile(app, path);
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    expect(res.body.superTimelineOnly).toBe(true);
    const job = await waitFor(settledJob(jobManager));
    expect(job.status, JSON.stringify(job)).toBe("succeeded");
    const rows = await superRows(superTimelineStore);
    expect(rows.length).toBe(ROWS);
    expect(rows.every((e) => /^offline-[0-9a-f]{16}-Windows\.NTFS\.MFT-e\d+$/.test(e.id))).toBe(true);
    expect((await stateStore.load("c1")).forensicTimeline).toEqual([]);
    // #3357: the import's activity entry names the build the zip came from, by its full id.
    const entries = await activityLogStore.load("c1", { category: "import" });
    expect(entries.length).toBe(1);
    expect(entries[0]).toMatchObject({
      action: "import",
      targetType: "collector-build",
      targetId: build.buildId,
    });
    expect(entries[0].detail).toContain(`collector build ${build.buildId}`);
  }, 60_000);
});
