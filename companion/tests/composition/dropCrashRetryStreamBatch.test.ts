import { describe, expect, it, vi } from "vitest";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, open, readFile, readdir, stat, unlink, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createImportIngest, type ImportIngestDeps } from "../../src/composition/importIngest.js";
import { createDropFolder, dropDirOf } from "../../src/composition/dropFolder.js";
import type { IngestDiskFile } from "../../src/composition/importIngestDisk.js";
import { reusableCopyStreamed } from "../../src/composition/dropRetryCopy.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { buildRuntimePipeline } from "../../src/server.js";

// #3894: #3884's reuse of an interrupted drop import's stored copy, extended to the two paths it
// left out — a file streamed from disk (over the drop cap) and a member of a small-file text batch.
// The server stops after the copy is stored and before the file leaves drop/; the retry keeps one
// copy, one custody record and one imports-index line per file. A changed or missing copy is still
// stored anew. Synthetic data.

const DIE_HERE = (): Promise<never> => new Promise<never>(() => {}); // the process died here
const sha = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");

// ---- fixtures ----

const CT_NAME = "trail.json";
const STREAM_CAP = 1024; // a few KB of CloudTrail is over the cap and streams
const ctRecord = (i: number) => ({
  eventVersion: "1.09",
  userIdentity: { type: "IAMUser", arn: `arn:aws:iam::123456789012:user/ops${i}`, userName: `ops${i}` },
  eventTime: new Date(Date.UTC(2026, 9, 1, 10, 0, i)).toISOString(),
  eventSource: i % 4 === 0 ? "cloudtrail.amazonaws.com" : "iam.amazonaws.com",
  eventName: i % 4 === 0 ? "StopLogging" : "ListUsers",
  awsRegion: "us-east-1",
  sourceIPAddress: "198.51.100.7",
  eventID: `00000000-0000-4000-b000-${String(i).padStart(12, "0")}`,
  eventType: "AwsApiCall",
});
const cloudTrail = (n: number): string =>
  JSON.stringify({ Records: Array.from({ length: n }, (_, i) => ctRecord(i)) });

const HOSTS = ["ws-1.example.test", "ws-2.example.test", "srv-1.example.test"];
function mdeFile(n: number, rows = 12): string {
  const out: string[] = [];
  for (let i = 0; i < rows; i++)
    out.push(
      JSON.stringify({
        Timestamp: new Date(Date.UTC(2026, 1, 1) + (n * rows + i) * 60_000).toISOString(),
        ActionType: i % 5 === 0 ? "LdapSearch" : "LogonSuccess",
        AccountName: `user${i % 4}`,
        AccountDomain: "example.test",
        DeviceName: HOSTS[i % HOSTS.length],
        IPAddress: `10.0.${n}.${i + 1}`,
        ReportId: `r-${n}-${i}`,
        Protocol: "Kerberos",
      }),
    );
  return out.join("\n") + "\n";
}
const MEMBERS = ["a1.jsonl", "a2.jsonl", "a3.jsonl"];

// ---- harness ----

async function caseRoot() {
  const root = await mkdtemp(join(tmpdir(), "dfir-drop-crash-retry-sb-"));
  const store = new CaseStore(join(root, "cases"));
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const announced: string[] = []; // one per custody "collected" record
  store.onArtifactStored(async (a) => void announced.push(a.sha256));
  const dropDir = dropDirOf(store, "c1");
  await mkdir(dropDir, { recursive: true });
  return { store, announced, dropDir };
}
type Root = Awaited<ReturnType<typeof caseRoot>>;

/** One server process over the case: its own state store, import lock and drop folder. */
function incarnation(
  r: Root,
  wrapDisk?: (real: IngestDiskFile) => IngestDiskFile,
  cap?: number, // a whole-read ceiling: a small one makes a few KB of CloudTrail stream
) {
  const { store } = r;
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const ingest = createImportIngest({
    store,
    options: { pipeline, stateStore, importMetaStore: new ImportMetaStore(store) },
    runStateExclusive: async (_caseId: string, fn: () => Promise<unknown>) => fn(),
    importLock: new ImportLock(),
    recordImporterRun: () => {},
    redactErr: (err: unknown) => String((err as Error).message ?? err),
    autoTagImported: async () => {},
    getControl: async () => ({ enabled: true }),
    applyWhitelistToCase: async () => ({ matched: 0, added: 0 }),
    applyNsrlToCase: async () => ({ matchedIocs: 0, matchedEvents: 0, added: 0 }),
    applyDeobfuscationToCase: async () => ({ deobfuscated: 0, newIocs: 0, reanalyzed: 0 }),
    resynthesizeInBackground: () => {},
    pushImportCheckpoint: async () => {},
  } as unknown as ImportIngestDeps);
  const activity = new ActivityLogStore(store);
  const refuse = (): never => {
    throw new Error("not expected to be reached");
  };
  const drops = createDropFolder({
    store,
    options: { dropStatusStore: new DropStatusStore(store), stateStore, activityLogStore: activity },
    hasAiProvider: () => false,
    getControl: refuse,
    recordImportFailure: () => {},
    dispatchNotify: () => {},
    resolveImportKind: (n: string, t: string) => ingest.resolveImportKind(n, t),
    ingestStreamed: ingest.ingestStreamed,
    ingestDiskFile: wrapDisk ? wrapDisk(ingest.ingestDiskFile) : ingest.ingestDiskFile,
    dropBatch: ingest.dropBatch,
    ingestMacLoginItemBinary: refuse,
    liveToolConfigs: () => new Map(),
    resolveToolForExt: () => null,
    rawExtClaimed: () => false,
    runDropToolAndIngest: refuse,
    indexCaptureText: refuse,
    captureBuffers: new Map(),
    flush: refuse,
    ...(cap ? { dropWholeReadSafeBytes: cap } : {}),
  });
  return { stateStore, activity, drops };
}
type Incarnation = ReturnType<typeof incarnation>;

async function sweep(i: Incarnation): Promise<void> {
  await i.drops.scanCaseDrops("c1"); // settle pass
  await i.drops.scanCaseDrops("c1");
}

const copiesOf = (r: Root, name: string) =>
  readdir(r.store.importsDir("c1")).then((n) => n.filter((f) => f.endsWith(`_${name}`)));
const indexLinesOf = async (r: Root, name: string) =>
  (await readFile(r.store.importsLogPath("c1"), "utf8"))
    .split("\n")
    .filter((l) => l.includes(`"originalName":"${name}"`));
const forensicTotal = async (i: Incarnation) =>
  (await i.stateStore.queryForensicTimeline("c1", { limit: 1 })).total;
const importEntries = (i: Incarnation, n: number) =>
  vi.waitFor(
    async () => {
      const e = await i.activity.load("c1", { category: "import" });
      expect(e.length).toBeGreaterThanOrEqual(n);
      return e;
    },
    { timeout: 5_000 },
  );

// ---- streamed ----

/** The first server streams the file, stores and imports it, then dies before the file moves. */
async function crashAfterStreamedImport(r: Root): Promise<void> {
  let imported = 0;
  const dying = incarnation(
    r,
    (real) =>
      async (...args) => {
        await real(...args);
        imported++;
        return DIE_HERE();
      },
    STREAM_CAP,
  );
  await dying.drops.scanCaseDrops("c1");
  void dying.drops.scanCaseDrops("c1");
  await vi.waitFor(() => expect(imported).toBe(1), { timeout: 15_000 });
}

describe("a streamed drop import the server stopped before the file moved (#3894)", () => {
  it("reuses the stored copy on the retry: one copy, one custody record, one index line", async () => {
    const text = cloudTrail(40);
    const clean = await caseRoot();
    await writeFile(join(clean.dropDir, CT_NAME), text, "utf8");
    const once = incarnation(clean, undefined, STREAM_CAP);
    await sweep(once);
    const expected = await forensicTotal(once);
    expect(expected).toBeGreaterThan(0);

    const r = await caseRoot();
    await writeFile(join(r.dropDir, CT_NAME), text, "utf8");
    await crashAfterStreamedImport(r);
    expect(await copiesOf(r, CT_NAME)).toEqual([`0001_${CT_NAME}`]);
    // The events the interrupted attempt put in the case whose source is the stored copy.
    const fromCopy = (
      await new StateStore(r.store).queryForensicTimeline("c1", { limit: 10_000 })
    ).entities.filter((e) => e.sourceScreenshots.includes(`0001_${CT_NAME}`)).length;
    expect(fromCopy).toBeGreaterThan(0);

    const restarted = incarnation(r, undefined, STREAM_CAP);
    await sweep(restarted);

    expect(await copiesOf(r, CT_NAME)).toEqual([`0001_${CT_NAME}`]);
    expect(r.announced.filter((h) => h === sha(text))).toHaveLength(1);
    expect(await indexLinesOf(r, CT_NAME)).toHaveLength(1);
    expect(await readdir(join(r.dropDir, "_processed"))).toContain(CT_NAME);
    expect(await forensicTotal(restarted)).toBe(expected); // rows fold under the same source file
    const ids = (await restarted.stateStore.queryForensicTimeline("c1", { limit: 10_000 })).entities.map(
      (e) => e.id,
    );
    expect(new Set(ids).size).toBe(ids.length);
    const entries = await importEntries(restarted, 1);
    expect(entries).toHaveLength(1);
    expect(entries[0].detail).toContain(
      `resumed after a restart; reused stored copy 0001_${CT_NAME}; ${fromCopy} event(s) from the interrupted attempt were already in the case`,
    );
  }, 30_000);

  it("imports the recorded copy when the server stopped after storing it, before importing anything", async () => {
    const text = cloudTrail(40);
    const clean = await caseRoot();
    await writeFile(join(clean.dropDir, CT_NAME), text, "utf8");
    const once = incarnation(clean, undefined, STREAM_CAP);
    await sweep(once);
    const expected = await forensicTotal(once);

    const r = await caseRoot();
    await writeFile(join(r.dropDir, CT_NAME), text, "utf8");
    let stored = 0;
    const dying = incarnation(
      r,
      (real) => (caseId, kind, handle, name, assetHost, debug, onStored, reuse) =>
        real(
          caseId,
          kind,
          handle,
          name,
          assetHost,
          debug,
          async (copy) => {
            await onStored?.(copy);
            stored++;
            return DIE_HERE(); // the copy is stored and recorded; nothing is imported yet
          },
          reuse,
        ),
      STREAM_CAP,
    );
    await dying.drops.scanCaseDrops("c1");
    void dying.drops.scanCaseDrops("c1");
    await vi.waitFor(() => expect(stored).toBe(1), { timeout: 15_000 });
    expect(await forensicTotal(dying)).toBe(0);

    const restarted = incarnation(r, undefined, STREAM_CAP);
    await sweep(restarted);

    expect(await copiesOf(r, CT_NAME)).toEqual([`0001_${CT_NAME}`]);
    expect(r.announced.filter((h) => h === sha(text))).toHaveLength(1);
    expect(await indexLinesOf(r, CT_NAME)).toHaveLength(1);
    expect(await readdir(join(r.dropDir, "_processed"))).toContain(CT_NAME);
    expect(await forensicTotal(restarted)).toBe(expected);
    const [entry] = await importEntries(restarted, 1);
    expect(entry.detail).toContain(
      `resumed after a restart; reused stored copy 0001_${CT_NAME}; 0 event(s) from the interrupted attempt were already in the case`,
    );
  }, 30_000);

  it("stores a new copy when the dropped file changed before the retry (same size and mtime)", async () => {
    const r = await caseRoot();
    const path = join(r.dropDir, CT_NAME);
    const text = cloudTrail(40);
    const when = new Date("2026-12-01T00:00:00Z");
    await writeFile(path, text, "utf8");
    await utimes(path, when, when);
    await crashAfterStreamedImport(r);
    const changed = text.replace("198.51.100.7", "198.51.100.8"); // one byte, same length
    await writeFile(path, changed, "utf8");
    await utimes(path, when, when);

    const restarted = incarnation(r, undefined, STREAM_CAP);
    await sweep(restarted);

    expect([...(await copiesOf(r, CT_NAME))].sort()).toEqual([`0001_${CT_NAME}`, `0002_${CT_NAME}`]);
    expect(sha(await readFile(join(r.store.importsDir("c1"), `0002_${CT_NAME}`)))).toBe(sha(changed));
    const [entry] = await importEntries(restarted, 1);
    expect(entry.detail).not.toMatch(/resumed after a restart/);
  }, 30_000);

  it("stores a new copy when the recorded copy is gone", async () => {
    const r = await caseRoot();
    await writeFile(join(r.dropDir, CT_NAME), cloudTrail(40), "utf8");
    await crashAfterStreamedImport(r);
    await unlink(join(r.store.importsDir("c1"), `0001_${CT_NAME}`));

    const restarted = incarnation(r, undefined, STREAM_CAP);
    await sweep(restarted);

    expect(await copiesOf(r, CT_NAME)).toEqual([`0002_${CT_NAME}`]);
    expect(await readdir(join(r.dropDir, "_processed"))).toContain(CT_NAME);
    const [entry] = await importEntries(restarted, 1);
    expect(entry.detail).not.toMatch(/resumed after a restart/);
  }, 30_000);
});

// ---- text batch ----

describe("a text-batch drop import the server stopped mid-batch (#3894)", () => {
  it("reuses each member's stored copy when the members retry one by one", async () => {
    const clean = await caseRoot();
    for (const [i, m] of MEMBERS.entries()) await writeFile(join(clean.dropDir, m), mdeFile(i + 1), "utf8");
    const once = incarnation(clean);
    await sweep(once);
    const expected = await forensicTotal(once);
    expect(expected).toBeGreaterThan(0);

    const r = await caseRoot();
    for (const [i, m] of MEMBERS.entries()) await writeFile(join(r.dropDir, m), mdeFile(i + 1), "utf8");
    // The first server stores members 1 and 2, then dies as member 3 starts to store.
    const real = r.store.nextImportSeq.bind(r.store);
    let calls = 0;
    r.store.nextImportSeq = async (caseId: string) => (++calls === 3 ? DIE_HERE() : real(caseId));
    const dying = incarnation(r);
    await dying.drops.scanCaseDrops("c1");
    void dying.drops.scanCaseDrops("c1");
    await vi.waitFor(() => expect(calls).toBe(3), { timeout: 15_000 });
    r.store.nextImportSeq = real;
    expect(await copiesOf(r, MEMBERS[0])).toEqual([`0001_${MEMBERS[0]}`]);
    expect(await copiesOf(r, MEMBERS[1])).toEqual([`0002_${MEMBERS[1]}`]);

    const restarted = incarnation(r);
    await sweep(restarted);

    for (const [i, m] of MEMBERS.entries()) {
      expect(await copiesOf(r, m)).toHaveLength(1);
      expect(r.announced.filter((h) => h === sha(mdeFile(i + 1)))).toHaveLength(1);
      expect(await indexLinesOf(r, m)).toHaveLength(1);
    }
    expect(await copiesOf(r, MEMBERS[0])).toEqual([`0001_${MEMBERS[0]}`]);
    expect(await copiesOf(r, MEMBERS[1])).toEqual([`0002_${MEMBERS[1]}`]);
    expect([...(await readdir(join(r.dropDir, "_processed")))].sort()).toEqual(
      expect.arrayContaining(MEMBERS),
    );
    expect(await forensicTotal(restarted)).toBe(expected);
    const entries = await importEntries(restarted, 3);
    for (const m of MEMBERS.slice(0, 2))
      expect(entries.find((e) => e.detail.includes(`(${m})`))?.detail).toMatch(/resumed after a restart/);
    expect(entries.find((e) => e.detail.includes(`(${MEMBERS[2]})`))?.detail).not.toMatch(
      /resumed after a restart/,
    );
  }, 30_000);
});

// ---- the streamed reuse check ----

describe("reusableCopyStreamed (#3894)", () => {
  async function setup(copyBody: string, dropBody: string) {
    const r = await caseRoot();
    await mkdir(r.store.importsDir("c1"), { recursive: true });
    await writeFile(join(r.store.importsDir("c1"), "0001_x.json"), copyBody);
    const dropPath = join(r.dropDir, "x.json");
    await writeFile(dropPath, dropBody);
    const prior = {
      name: "0001_x.json",
      seq: 1,
      importedAt: "2026-12-19T00:00:00.000Z",
      sha256: sha(dropBody),
    };
    return { r, dropPath, prior };
  }

  it("returns the prior copy when both the file and the copy hash to the recorded SHA-256", async () => {
    const { r, dropPath, prior } = await setup("same-bytes", "same-bytes");
    const handle = await open(dropPath, "r");
    try {
      expect(await reusableCopyStreamed(r.store, "c1", prior, handle)).toEqual(prior);
    } finally {
      await handle.close();
    }
  });

  it("returns undefined when the copy's size differs, and when there is no prior copy", async () => {
    const { r, dropPath, prior } = await setup("other-size-bytes", "same-bytes");
    const handle = await open(dropPath, "r");
    try {
      expect(await reusableCopyStreamed(r.store, "c1", prior, handle)).toBeUndefined();
      expect(await reusableCopyStreamed(r.store, "c1", undefined, handle)).toBeUndefined();
    } finally {
      await handle.close();
    }
  });

  it("returns undefined when the copy was altered in place (same size)", async () => {
    const { r, dropPath, prior } = await setup("same-bytez", "same-bytes");
    const handle = await open(dropPath, "r");
    try {
      expect(await reusableCopyStreamed(r.store, "c1", prior, handle)).toBeUndefined();
      expect((await stat(join(r.store.importsDir("c1"), prior.name))).size).toBe(10); // left as it was
    } finally {
      await handle.close();
    }
  });
});
