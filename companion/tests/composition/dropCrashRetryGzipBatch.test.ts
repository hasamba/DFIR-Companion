import { describe, expect, it, vi } from "vitest";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, readdir, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { createImportIngest, type ImportIngestDeps } from "../../src/composition/importIngest.js";
import { createDropFolder, dropDirOf } from "../../src/composition/dropFolder.js";
import type { IngestDiskFile } from "../../src/composition/importIngestDisk.js";
import { crashLoopReason } from "../../src/composition/dropInFlight.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { buildRuntimePipeline } from "../../src/server.js";

// #3895: the server stops while the drop folder imports a batch of small gzipped CloudTrail files.
// The retry after the restart must keep one stored copy, one custody record and one imports-index
// line per file (the members retry one by one and reuse the copy the batch stored), and a gzip file
// that stops the server twice moves to _failed/ like any other file. Synthetic data.

const DIE_HERE = (): Promise<never> => new Promise<never>(() => {}); // the process died here
const sha = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");

// ---- fixtures ----

const MEMBERS = ["ct_a1.json.gz", "ct_a2.json.gz", "ct_a3.json.gz"];
const ctRecord = (n: number, i: number, account: string) => ({
  eventVersion: "1.09",
  userIdentity: { type: "IAMUser", arn: `arn:aws:iam::${account}:user/ops${i}`, userName: `ops${i}` },
  eventTime: new Date(Date.UTC(2026, 9, n, 10, 0, i)).toISOString(),
  eventSource: i % 4 === 0 ? "cloudtrail.amazonaws.com" : "iam.amazonaws.com",
  eventName: i % 4 === 0 ? "StopLogging" : "ListUsers",
  awsRegion: "us-east-1",
  sourceIPAddress: "198.51.100.7",
  eventID: `00000000-0000-4000-b00${n}-${String(i).padStart(12, "0")}`,
  eventType: "AwsApiCall",
});
const ctJson = (n: number, account = "123456789012") =>
  JSON.stringify({ Records: Array.from({ length: 8 }, (_, i) => ctRecord(n, i, account)) });
const member = (n: number): Buffer => gzipSync(ctJson(n));

/** The same file with one value changed and the same gzip size: only its hash tells it apart. */
function sameSizeVariant(n: number): Buffer {
  const base = member(n);
  for (let d = 0; d < 1000; d++) {
    const v = gzipSync(ctJson(n, `123456789${String(d).padStart(3, "0")}`));
    if (v.length === base.length && !v.equals(base)) return v;
  }
  throw new Error("no same-size variant");
}

// ---- harness ----

async function caseRoot() {
  const root = await mkdtemp(join(tmpdir(), "dfir-drop-crash-retry-gz-"));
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
function incarnation(r: Root, wrapDisk?: (real: IngestDiskFile) => IngestDiskFile) {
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
  });
  return { stateStore, activity, drops };
}
type Incarnation = ReturnType<typeof incarnation>;

async function sweep(i: Incarnation): Promise<void> {
  await i.drops.scanCaseDrops("c1"); // settle pass
  await i.drops.scanCaseDrops("c1");
}

async function dropMembers(r: Root, bodies: readonly Buffer[]): Promise<void> {
  for (const [i, m] of MEMBERS.entries()) await writeFile(join(r.dropDir, m), bodies[i]);
}

/** The first server batches the members, merges 1 and 2, then dies as member 3 starts to store. */
async function crashMidBatch(r: Root): Promise<void> {
  const real = r.store.nextImportSeq.bind(r.store);
  let calls = 0;
  r.store.nextImportSeq = async (caseId: string) => (++calls === 3 ? DIE_HERE() : real(caseId));
  const dying = incarnation(r);
  await dying.drops.scanCaseDrops("c1");
  void dying.drops.scanCaseDrops("c1");
  await vi.waitFor(() => expect(calls).toBe(3), { timeout: 15_000 });
  r.store.nextImportSeq = real;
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
const entryFor = (entries: { detail: string }[], name: string) =>
  entries.filter((e) => e.detail.includes(name)).at(-1)?.detail ?? "";

describe("a gzip CloudTrail drop batch the server stopped mid-batch (#3895)", () => {
  it("reuses each member's stored copy when the members retry one by one", async () => {
    const bodies = MEMBERS.map((_, i) => member(i + 1));
    const clean = await caseRoot();
    await dropMembers(clean, bodies);
    const once = incarnation(clean);
    await sweep(once);
    const expected = await forensicTotal(once);
    expect(expected).toBeGreaterThan(0);
    expect(await indexLinesOf(clean, MEMBERS[0])).toHaveLength(1);

    const r = await caseRoot();
    await dropMembers(r, bodies);
    await crashMidBatch(r);
    expect(await copiesOf(r, MEMBERS[0])).toEqual([`0001_${MEMBERS[0]}`]);
    expect(await copiesOf(r, MEMBERS[1])).toEqual([`0002_${MEMBERS[1]}`]);

    const restarted = incarnation(r);
    await sweep(restarted);

    for (const [i, m] of MEMBERS.entries()) {
      expect(await copiesOf(r, m)).toHaveLength(1);
      expect(r.announced.filter((h) => h === sha(bodies[i]))).toHaveLength(1);
      expect(await indexLinesOf(r, m)).toHaveLength(1);
    }
    expect(await copiesOf(r, MEMBERS[0])).toEqual([`0001_${MEMBERS[0]}`]);
    expect(await copiesOf(r, MEMBERS[1])).toEqual([`0002_${MEMBERS[1]}`]);
    expect(await readdir(join(r.dropDir, "_processed"))).toEqual(expect.arrayContaining(MEMBERS));
    expect(await forensicTotal(restarted)).toBe(expected);
    const entries = await importEntries(restarted, 3);
    for (const m of MEMBERS.slice(0, 2)) expect(entryFor(entries, m)).toMatch(/resumed after a restart/);
    expect(entryFor(entries, MEMBERS[2])).not.toMatch(/resumed after a restart/);
  }, 30_000);

  it("stores a new copy for a member that changed before the retry (same size and mtime)", async () => {
    const r = await caseRoot();
    const bodies = MEMBERS.map((_, i) => member(i + 1));
    await dropMembers(r, bodies);
    const path = join(r.dropDir, MEMBERS[0]);
    const when = new Date("2026-12-01T00:00:00Z"); // whole seconds: mtimeMs survives the restore exactly
    await utimes(path, when, when);
    await crashMidBatch(r);
    const changed = sameSizeVariant(1);
    await writeFile(path, changed);
    await utimes(path, when, when);

    const restarted = incarnation(r);
    await sweep(restarted);

    const copies = [...(await copiesOf(r, MEMBERS[0]))].sort();
    expect(copies).toHaveLength(2);
    expect(copies[0]).toBe(`0001_${MEMBERS[0]}`);
    expect(sha(await readFile(join(r.store.importsDir("c1"), copies[1])))).toBe(sha(changed));
    expect(await copiesOf(r, MEMBERS[1])).toEqual([`0002_${MEMBERS[1]}`]); // the unchanged one reuses
    const entries = await importEntries(restarted, 3);
    expect(entryFor(entries, `(${MEMBERS[0]})`)).not.toMatch(/resumed after a restart/);
  }, 30_000);

  it("moves a member that stops the server in the batch and again alone to _failed", async () => {
    const r = await caseRoot();
    await dropMembers(
      r,
      MEMBERS.map((_, i) => member(i + 1)),
    );
    await crashMidBatch(r); // first stop: every member has one unreturned start

    let died = 0;
    const second = incarnation(r, (real) => async (...args) => {
      const res = await real(...args);
      if (args[3] !== MEMBERS[2]) return res;
      died++;
      return DIE_HERE(); // second stop: member 3, imported alone
    });
    await second.drops.scanCaseDrops("c1");
    void second.drops.scanCaseDrops("c1");
    await vi.waitFor(() => expect(died).toBe(1), { timeout: 15_000 });
    await vi.waitFor(
      async () =>
        expect(await readdir(join(r.dropDir, "_processed"))).toEqual(
          expect.arrayContaining(MEMBERS.slice(0, 2)),
        ),
      { timeout: 15_000 },
    );

    const third = incarnation(r);
    await sweep(third);

    expect(await readdir(join(r.dropDir, "_failed"))).toContain(MEMBERS[2]);
    expect(await readdir(r.dropDir)).not.toContain(MEMBERS[2]);
    const status = await new DropStatusStore(r.store).load("c1");
    expect(status?.failed.find((f) => f.reason === crashLoopReason(2))).toBeTruthy();
    expect(await readFile(join(r.dropDir, "drop-log.txt"), "utf8")).toMatch(
      /ct_a3\.json\.gz.*server stopped 2 times/,
    );
  }, 45_000);
});
