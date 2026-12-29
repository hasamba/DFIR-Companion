// #4357: the drop sweep opens and moves files by drop/<relpath>. A subfolder that is, or becomes, a link
// must neither bring a file in from outside drop/ nor send a dropped one out of it.
import { describe, it, expect, vi } from "vitest";
import { access, mkdtemp, mkdir, readdir, readFile, rename, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import type { JobManager } from "../../src/analysis/jobManager.js";
import { createDropFolder, dropDirOf } from "../../src/composition/dropFolder.js";
import { unlockParkedCollection } from "../../src/composition/dropOfflineCollection.js";
import { huntTree, writeTree } from "../helpers/huntExportFixture.js";
import { makeHarness } from "../helpers/dropHuntHarness.js";

const LINK_REFUSED = "symlink detected in drop folder — refused to read (security)";
const MOVE_OUT_REFUSED = "refused to move outside the drop folder (security)";

/** A jobs manager whose job is "ready" after `before` ran: between the listing and the reads. */
const jobsRunning = (before: (caseId: string) => Promise<void>): JobManager =>
  ({
    register: (job: { caseId: string }) => ({ jobId: "j", ready: before(job.caseId) }),
    progress: () => {},
    finish: async () => {},
    fail: async () => {},
    pinModel: () => {},
  }) as unknown as JobManager;

async function seed(
  opts: {
    cases?: string[];
    jobManager?: JobManager;
    ingest?: (text: string) => Promise<void>;
    casesRoot?: string;
  } = {},
) {
  const root = opts.casesRoot ?? (await mkdtemp(join(tmpdir(), "dfir-drop-linked-")));
  const store = new CaseStore(root);
  for (const caseId of opts.cases ?? ["c1"]) {
    await store.createCase({ caseId, name: "n", investigator: "i", aiProvider: null });
    await mkdir(dropDirOf(store, caseId), { recursive: true });
  }
  const seen: string[] = [];
  const ingestStreamed = vi.fn(async (...args: unknown[]) => {
    const text = JSON.stringify(args);
    seen.push(text);
    await opts.ingest?.(text);
    return { storedName: "s", addedEvents: 1, addedIocs: 0, analyzed: true };
  });
  const refuse = (): never => {
    throw new Error("not expected to be called");
  };
  const drops = createDropFolder({
    store,
    options: {
      dropStatusStore: new DropStatusStore(store),
      ...(opts.jobManager ? { jobManager: opts.jobManager } : {}),
    },
    hasAiProvider: () => false,
    getControl: refuse,
    recordImportFailure: () => {},
    dispatchNotify: () => {},
    resolveImportKind: () => "csv",
    ingestStreamed,
    ingestMacLoginItemBinary: refuse,
    ingestDiskFile: refuse,
    liveToolConfigs: () => new Map(),
    resolveToolForExt: () => null,
    rawExtClaimed: () => false,
    runDropToolAndIngest: refuse,
    indexCaptureText: refuse,
    captureBuffers: new Map(),
    flush: refuse,
  });
  const outside = await mkdtemp(join(tmpdir(), "dfir-drop-outside-"));
  return { store, drops, dropDir: dropDirOf(store, "c1"), outside, ingestStreamed, seen };
}

async function sweep(drops: { scanCaseDrops(id: string): Promise<void> }, times: number, caseId = "c1") {
  for (let i = 0; i < times; i++) await drops.scanCaseDrops(caseId);
}

const readLog = (dropDir: string) => readFile(join(dropDir, "drop-log.txt"), "utf8").catch(() => "");

async function dropCsv(dir: string, text = "h\ninside\n") {
  await mkdir(dir, { recursive: true });
  await writeFile(join(dir, "host.csv"), text, "utf8");
}

/** Move `dir` aside and put a link to `to` in its place. */
async function swapForLink(dir: string, to: string) {
  await rename(dir, `${to}-aside`);
  await symlink(to, dir, "junction");
}

describe("a subfolder swapped for a link after the listing (#4357)", () => {
  it("is refused: the outside file is neither imported nor moved, and the drop log says so", async () => {
    let swap = async (): Promise<void> => {};
    const h = await seed({ jobManager: jobsRunning(() => swap()) });
    await writeFile(join(h.outside, "host.csv"), "h\noutside-secret\n", "utf8");
    await dropCsv(join(h.dropDir, "sub"));
    swap = () => swapForLink(join(h.dropDir, "sub"), h.outside);

    await sweep(h.drops, 2);

    expect(h.ingestStreamed).not.toHaveBeenCalled();
    expect(await readFile(join(h.outside, "host.csv"), "utf8")).toContain("outside-secret");
    const log = await readLog(h.dropDir);
    expect(log).toContain(LINK_REFUSED);
    expect(log).toContain("symlink detected in drop folder — refused to move (security)");
  });

  it("is refused in each of two cases swept at the same time, while a clean file imports", async () => {
    const swaps = new Map<string, () => Promise<void>>();
    let waiting = 0;
    let open!: () => void;
    const both = new Promise<void>((r) => (open = r));
    const h = await seed({
      cases: ["c1", "c2"],
      // Both sweeps are past their listing before either one reads.
      jobManager: jobsRunning(async (caseId) => {
        if (++waiting === 2) open();
        await both;
        await swaps.get(caseId)?.();
        swaps.delete(caseId);
      }),
    });
    const two = dropDirOf(h.store, "c2");
    await writeFile(join(h.outside, "host.csv"), "h\noutside-secret\n", "utf8");
    for (const dir of [h.dropDir, two]) await dropCsv(join(dir, "sub"));
    await dropCsv(join(two, "clean"), "h\nclean\n");
    const otherOutside = await mkdtemp(join(tmpdir(), "dfir-drop-outside-"));
    await writeFile(join(otherOutside, "host.csv"), "h\noutside-secret\n", "utf8");
    swaps.set("c1", () => swapForLink(join(h.dropDir, "sub"), h.outside));
    swaps.set("c2", () => swapForLink(join(two, "sub"), otherOutside));
    await Promise.all([h.drops.scanCaseDrops("c1"), h.drops.scanCaseDrops("c2")]);
    await Promise.all([h.drops.scanCaseDrops("c1"), h.drops.scanCaseDrops("c2")]);

    expect(h.seen.join()).not.toContain("outside-secret");
    expect(h.ingestStreamed).toHaveBeenCalledTimes(1);
    expect(await readLog(h.dropDir)).toContain(LINK_REFUSED);
    expect(await readLog(two)).toContain(LINK_REFUSED);
  });
});

describe("a link planted where a handled file goes (#4357)", () => {
  it("keeps the file in drop/, creates nothing outside, and does not import it again", async () => {
    const h = await seed();
    await mkdir(join(h.dropDir, "_processed"), { recursive: true });
    await symlink(h.outside, join(h.dropDir, "_processed", "sub"), "junction");
    await dropCsv(join(h.dropDir, "sub", "deep"));

    await sweep(h.drops, 6);

    expect(h.ingestStreamed).toHaveBeenCalledTimes(1);
    expect(await readdir(h.outside)).toEqual([]);
    await access(join(h.dropDir, "sub", "deep", "host.csv"));
    expect(await readLog(h.dropDir)).toMatch(
      /IMPORTED\s+sub.deep.host\.csv.*could not be moved to _processed\/ \(refused to move outside the drop folder \(security\)\).*left in drop\//,
    );
  });

  it("refuses a _processed/ that is itself a link", async () => {
    const h = await seed();
    await symlink(h.outside, join(h.dropDir, "_processed"), "junction");
    await dropCsv(h.dropDir);

    await sweep(h.drops, 3);

    expect(h.ingestStreamed).toHaveBeenCalledTimes(1);
    expect(await readdir(h.outside)).toEqual([]);
    await access(join(h.dropDir, "host.csv"));
    expect(await readLog(h.dropDir)).toContain(MOVE_OUT_REFUSED);
  });

  it("refuses a link that leads nowhere", async () => {
    const h = await seed();
    await mkdir(join(h.dropDir, "_processed"), { recursive: true });
    const gone = join(h.outside, "gone");
    await symlink(gone, join(h.dropDir, "_processed", "sub"), "junction");
    await dropCsv(join(h.dropDir, "sub", "deep"));

    await sweep(h.drops, 2);

    expect(await readdir(h.outside)).toEqual([]);
    expect(await readLog(h.dropDir)).toContain(MOVE_OUT_REFUSED);
  });

  it("still works when drop/ is a link and the cases root is reached through one", async () => {
    const real = await mkdtemp(join(tmpdir(), "dfir-drop-real-"));
    await symlink(real, `${real}-alias`, "junction");
    const h = await seed({ casesRoot: `${real}-alias` });
    const elsewhere = join(h.outside, "drop");
    await rename(h.dropDir, elsewhere);
    await symlink(elsewhere, h.dropDir, "junction");
    await dropCsv(join(h.dropDir, "sub"));

    await sweep(h.drops, 2);

    expect(h.ingestStreamed).toHaveBeenCalledTimes(1);
    await access(join(elsewhere, "_processed", "sub", "host.csv"));
  });

  it("names a refused _skipped/ move of an unzipped hunt in the drop log, once", async () => {
    const h = await makeHarness();
    const outside = await mkdtemp(join(tmpdir(), "dfir-drop-outside-"));
    await mkdir(join(h.dropDir, "_skipped"), { recursive: true });
    await symlink(outside, join(h.dropDir, "_skipped", "Hunt1"), "junction");
    await writeTree(h.dropDir, huntTree("full", "Hunt1"));

    for (let i = 0; i < 4; i++) await h.sweep();

    expect(h.calls).toEqual([]);
    expect(await readdir(outside)).toEqual([]);
    const lines = (await readLog(h.dropDir)).split("\n").filter((l) => l.includes(MOVE_OUT_REFUSED));
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/FAILED\s+Hunt1\/.*could not be moved to _skipped\/.*the hunt waits/);
  });
});

describe("unlocking a parked collection behind a link (#4357)", () => {
  it("is refused, reported in the drop log, and nothing moves", async () => {
    const h = await seed();
    await writeFile(join(h.outside, "host.zip"), "outside-secret", "utf8");
    await mkdir(join(h.dropDir, "_encrypted"), { recursive: true });
    await symlink(h.outside, join(h.dropDir, "_encrypted", "sub"), "junction");

    const result = await unlockParkedCollection({} as Parameters<typeof unlockParkedCollection>[0], {
      caseId: "c1",
      dropDir: h.dropDir,
      rel: "_encrypted/sub/host.zip",
      password: "demo",
    });

    expect(result).toEqual({
      status: "done",
      movedTo: "_encrypted/sub/host.zip",
      outcome: { ok: false, reason: LINK_REFUSED },
    });
    expect(await readLog(h.dropDir)).toMatch(/FAILED\s+_encrypted\/sub\/host\.zip\s+— symlink detected/);
    expect(await readdir(h.outside)).toEqual(["host.zip"]);
  });
});
