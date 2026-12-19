import { describe, expect, it, vi } from "vitest";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, readdir, stat, unlink, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createImportIngest, type ImportIngestDeps } from "../../src/composition/importIngest.js";
import { createDropFolder, dropDirOf } from "../../src/composition/dropFolder.js";
import type { DropIngestStreamed } from "../../src/composition/dropRetryCopy.js";
import { createDropInFlight, parseInFlight } from "../../src/composition/dropInFlight.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { buildRuntimePipeline } from "../../src/server.js";

// #3884: the server stops after a drop import merged its rows but before the file left drop/. The
// retry on the next start must reuse the copy that attempt stored (one copy, one custody record,
// one imports-index line) and its activity entry must credit the rows the attempt already merged,
// not read "+0 event(s)". A changed file, or a missing copy, is still stored anew. Synthetic data.

const NAME = "probe.jsonl";

function thorLines(n: number): string {
  return (
    Array.from({ length: n }, (_, i) =>
      JSON.stringify({
        type: "THOR",
        level: "Alert",
        module: "Filescan",
        message: "Malware file found",
        time: new Date(Date.UTC(2026, 4, 2, 10, 0, i)).toISOString(),
        hostname: "WS-EXAMPLE-01",
        file: `C:\\Temp\\sample-${i}.exe`,
        score: 120,
      }),
    ).join("\n") + "\n"
  );
}

const DIE_HERE = (): Promise<never> => new Promise<never>(() => {}); // the process died here

async function world() {
  const root = await mkdtemp(join(tmpdir(), "dfir-drop-crash-retry-"));
  const store = new CaseStore(join(root, "cases"));
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const announced: string[] = []; // one per custody "collected" record
  store.onArtifactStored(async (a) => void announced.push(a.sha256));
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
  const dropDir = dropDirOf(store, "c1");
  await mkdir(dropDir, { recursive: true });
  return { store, stateStore, ingest, activity, announced, dropDir };
}

type World = Awaited<ReturnType<typeof world>>;

/** A server incarnation: its own drop folder over the same case store, as a restart builds one. */
function incarnation(w: World, ingestStreamed: DropIngestStreamed) {
  const refuse = (): never => {
    throw new Error("not expected to be reached");
  };
  return createDropFolder({
    store: w.store,
    options: {
      dropStatusStore: new DropStatusStore(w.store),
      stateStore: w.stateStore,
      activityLogStore: w.activity,
    },
    hasAiProvider: () => false,
    getControl: refuse,
    recordImportFailure: () => {},
    dispatchNotify: () => {},
    resolveImportKind: (n: string, t: string) => w.ingest.resolveImportKind(n, t),
    ingestStreamed,
    ingestDiskFile: refuse,
    ingestMacLoginItemBinary: refuse,
    liveToolConfigs: () => new Map(),
    resolveToolForExt: () => null,
    rawExtClaimed: () => false,
    runDropToolAndIngest: refuse,
    indexCaptureText: refuse,
    captureBuffers: new Map(),
    flush: refuse,
  });
}

/** The first server: the import merges its rows, then the process dies before the file moves. */
async function crashAfterMerge(w: World): Promise<void> {
  let merged = 0;
  const dying: DropIngestStreamed = async (...args) => {
    await w.ingest.ingestStreamed(...args);
    merged++;
    return DIE_HERE();
  };
  const drops = incarnation(w, dying);
  await drops.scanCaseDrops("c1"); // settle pass
  void drops.scanCaseDrops("c1");
  await vi.waitFor(() => expect(merged).toBe(1), { timeout: 15_000 });
}

/** The restarted server: its sweep runs to the end. */
async function restartAndSweep(w: World): Promise<void> {
  const drops = incarnation(w, w.ingest.ingestStreamed);
  await drops.scanCaseDrops("c1");
  await drops.scanCaseDrops("c1");
}

const sha = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");
const storedCopies = (w: World) =>
  readdir(w.store.importsDir("c1")).then((n) => n.filter((f) => f.endsWith(NAME)));
const indexLines = async (w: World) =>
  (await readFile(w.store.importsLogPath("c1"), "utf8")).split("\n").filter((l) => l.includes(NAME));
const forensicTotal = async (w: World) =>
  (await w.stateStore.queryForensicTimeline("c1", { limit: 1 })).total;
const importEntries = (w: World) =>
  vi.waitFor(
    async () => {
      const e = await w.activity.load("c1", { category: "import" });
      expect(e.length).toBeGreaterThan(0);
      return e;
    },
    { timeout: 5_000 },
  );

describe("a drop import the server stopped after it merged (#3884)", () => {
  it("reuses the stored copy on the retry and credits the rows already merged", async () => {
    const w = await world();
    const text = thorLines(300);
    await writeFile(join(w.dropDir, NAME), text, "utf8");
    await crashAfterMerge(w);
    const before = await forensicTotal(w);
    expect(before).toBeGreaterThan(0);
    expect(await storedCopies(w)).toEqual([`0001_${NAME}`]);

    await restartAndSweep(w);

    expect(await storedCopies(w)).toEqual([`0001_${NAME}`]); // one copy of those bytes
    expect(announced(w, text)).toBe(1); // one custody "collected" record
    expect(await indexLines(w)).toHaveLength(1);
    expect(await readdir(join(w.dropDir, "_processed"))).toContain(NAME);
    expect(await readdir(w.dropDir)).not.toContain(NAME);
    expect(await forensicTotal(w)).toBe(before); // no duplicate events
    const entries = await importEntries(w);
    expect(entries).toHaveLength(1);
    expect(entries[0].detail).toBe(
      `drop folder (${NAME}) — resumed after a restart; reused stored copy 0001_${NAME}; ` +
        `${before} event(s) from the interrupted attempt were already in the case, +0 event(s), +0 IOC(s) this run`,
    );
  }, 30_000);

  it("stores a new copy when the dropped file changed before the retry (same size and mtime)", async () => {
    const w = await world();
    const path = join(w.dropDir, NAME);
    const text = thorLines(300);
    const when = new Date("2026-12-01T00:00:00Z"); // whole seconds: mtimeMs survives the restore exactly
    await writeFile(path, text, "utf8");
    await utimes(path, when, when);
    await crashAfterMerge(w);
    const changed = text.replace("WS-EXAMPLE-01", "WS-EXAMPLE-02"); // one byte, same length
    await writeFile(path, changed, "utf8");
    await utimes(path, when, when);
    // The crash guard still sees the same version, with its stored copy: only the hash differs.
    const { size, mtimeMs } = await stat(path);
    expect(await createDropInFlight(w.store).storedCopy!("c1", NAME, { size, mtimeMs })).toMatchObject({
      name: `0001_${NAME}`,
    });

    await restartAndSweep(w);

    expect([...(await storedCopies(w))].sort()).toEqual([`0001_${NAME}`, `0002_${NAME}`]);
    expect(sha(await readFile(join(w.store.importsDir("c1"), `0002_${NAME}`)))).toBe(sha(changed));
    const [entry] = await importEntries(w);
    expect(entry.detail).not.toMatch(/resumed after a restart/);
  }, 30_000);

  it("finishes a merge the server stopped part-way through, from the same copy, without duplicates", async () => {
    const text = thorLines(300);
    const clean = await world(); // the same file imported once, start to finish
    await writeFile(join(clean.dropDir, NAME), text, "utf8");
    await restartAndSweep(clean);
    const expected = await forensicTotal(clean);
    expect(expected).toBeGreaterThan(100);

    const w = await world();
    const path = join(w.dropDir, NAME);
    await writeFile(path, text, "utf8");
    // The killed attempt: stored the whole file, merged its first 100 rows, never settled or moved it.
    const stored = await w.ingest.persistEvidence("c1", NAME, text);
    const firstRows = text.split("\n").slice(0, 100).join("\n") + "\n";
    await w.ingest.dispatchImport("thor", "c1", firstRows, {
      label: stored.storedName,
      idPrefix: `${stored.seq}`,
      importedAt: stored.importedAt,
    });
    const partial = await forensicTotal(w);
    expect(partial).toBeGreaterThan(0);
    const { size, mtimeMs } = await stat(path);
    const guard = createDropInFlight(w.store);
    await guard.recordStored!(
      "c1",
      NAME,
      { size, mtimeMs },
      { ...stored, name: stored.storedName, sha256: sha(text) },
    );
    await guard.begin("c1", NAME, { size, mtimeMs });

    await restartAndSweep(w);

    expect(await storedCopies(w)).toEqual([stored.storedName]);
    expect(await forensicTotal(w)).toBe(expected);
    const ids = (await w.stateStore.queryForensicTimeline("c1", { limit: 10_000 })).entities.map((e) => e.id);
    expect(new Set(ids).size).toBe(ids.length);
    const [entry] = await importEntries(w);
    expect(entry.detail).toContain(
      `resumed after a restart; reused stored copy ${stored.storedName}; ${partial} event(s) from the interrupted attempt were already in the case, +${expected - partial} event(s)`,
    );
  }, 30_000);

  it("stores a new copy when the recorded copy is gone", async () => {
    const w = await world();
    await writeFile(join(w.dropDir, NAME), thorLines(300), "utf8");
    await crashAfterMerge(w);
    await unlink(join(w.store.importsDir("c1"), `0001_${NAME}`));

    await restartAndSweep(w);

    expect(await storedCopies(w)).toEqual([`0002_${NAME}`]);
    expect(await readdir(join(w.dropDir, "_processed"))).toContain(NAME);
    const [entry] = await importEntries(w);
    expect(entry.detail).not.toMatch(/resumed after a restart/);
  }, 30_000);
});

function announced(w: World, text: string): number {
  return w.announced.filter((h) => h === sha(Buffer.from(text, "utf8"))).length;
}

describe("the in-flight marker's stored copy (#3884)", () => {
  const v1 = { size: 100, mtimeMs: 1000 };
  const copy = {
    name: `0003_${NAME}`,
    seq: 3,
    importedAt: "2026-12-19T00:00:00.000Z",
    sha256: "a".repeat(64),
  };

  it("keeps the copy across a start of the same version and drops it for a changed file", async () => {
    const w = await world();
    const guard = createDropInFlight(w.store);
    await guard.recordStored!("c1", NAME, v1, copy); // stored before the start is counted
    await guard.begin("c1", NAME, v1);
    expect(await guard.storedCopy!("c1", NAME, v1)).toEqual(copy);
    expect(await guard.started!("c1", NAME, v1)).toBe(true);
    const changed = { size: 101, mtimeMs: 1000 };
    expect(await guard.storedCopy!("c1", NAME, changed)).toBeNull();
    await guard.begin("c1", NAME, changed);
    expect(await guard.storedCopy!("c1", NAME, changed)).toBeNull();
    await guard.end("c1", NAME);
    expect(await guard.storedCopy!("c1", NAME, v1)).toBeNull();
  });

  it("drops a malformed stored copy but keeps the crash count", () => {
    const entry = { relpath: NAME, ...v1, starts: 1 };
    const bad = [
      { ...copy, name: "../0003_x" },
      { ...copy, name: "0003_a/b" },
      { ...copy, seq: 4 }, // the name's number is its sequence
      { ...copy, sha256: "zz" },
    ];
    for (const stored of bad)
      expect(parseInFlight(JSON.stringify({ entries: [{ ...entry, stored }] }))).toEqual([entry]);
    expect(parseInFlight(JSON.stringify({ entries: [{ ...entry, stored: copy }] }))).toEqual([
      { ...entry, stored: copy },
    ]);
  });
});
