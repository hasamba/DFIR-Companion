import { describe, it, expect, vi } from "vitest";
import { mkdtemp, mkdir, writeFile, appendFile, rm, chmod, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { createDropFolder, dropDirOf } from "../../src/composition/dropFolder.js";
import { createDropParked } from "../../src/composition/dropParked.js";
import type { ToolConfig } from "../../src/integrations/tools/toolConfig.js";

// #3624: a raw file in drop/ that waits for a tool (no auto-run tool for its type) stays in place, so
// the settle check called it ready on every poll — and every poll registered a new "import" job that
// did nothing, logged "0 imported, 0 failed" and pushed a drop-status change to every dashboard. On a
// large case that kept the dashboard re-reading heavy panels without end (#3620). An unchanged waiting
// file is now left alone until it changes or the tool setup does; the banner keeps listing it.
// Synthetic files only.

async function seed() {
  const root = await mkdtemp(join(tmpdir(), "dfir-drop-parked-"));
  const store = new CaseStore(root);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const dropDir = dropDirOf(store, "c1");
  await mkdir(dropDir, { recursive: true });
  const dropStatusStore = new DropStatusStore(store);
  const refuse = (): never => {
    throw new Error("not expected to be called");
  };
  const jobs: string[] = [];
  const pushes: string[] = [];
  let tools = new Map<string, ToolConfig>();
  // A custom tool's extension list lives outside the config map: routing can change with no config edit.
  let claimedBy: string | null = null;
  let onClaimCheck: () => void = () => {};
  const runTool = vi.fn(async () => ({ submitted: false }));
  const drops = createDropFolder({
    store,
    options: {
      dropStatusStore,
      onDropStatus: (c: string) => pushes.push(c),
      jobManager: {
        register: (j: { label: string }) => {
          jobs.push(j.label);
          return { jobId: `j${jobs.length}`, ready: Promise.resolve() };
        },
        finish: async () => {},
        fail: async () => {},
        progress: () => {},
        pinModel: () => {},
      } as never,
    },
    hasAiProvider: () => false,
    getControl: refuse,
    recordImportFailure: () => {},
    dispatchNotify: vi.fn(),
    resolveImportKind: () => "csv",
    ingestStreamed: async () => ({
      storedName: "s",
      addedEvents: 1,
      addedIocs: 0,
      analyzed: true,
    }),
    ingestMacLoginItemBinary: refuse,
    ingestDiskFile: refuse,
    liveToolConfigs: () => tools,
    resolveToolForExt: (ext: string, configured: Map<string, ToolConfig>) =>
      ext === ".rawimg" && configured.has("imgtool") ? "imgtool" : ext === ".rawimg" ? claimedBy : null,
    rawExtClaimed: (ext: string) => {
      onClaimCheck();
      return ext === ".rawimg";
    },
    runDropToolAndIngest: runTool,
    indexCaptureText: refuse,
    captureBuffers: new Map(),
    flush: refuse,
  });
  const setTools = (t: Map<string, ToolConfig>) => (tools = t);
  const setClaimedBy = (id: string | null) => (claimedBy = id);
  const duringClaimCheck = (fn: () => void) => (onClaimCheck = fn);
  return { dropDir, dropStatusStore, drops, jobs, pushes, runTool, setTools, setClaimedBy, duringClaimCheck };
}

const pendingOf = async (s: DropStatusStore) => (await s.load("c1")).pendingRawInputs.map((p) => p.relpath);

describe("a drop file waiting for a tool is not re-swept every poll (#3624)", () => {
  it("one job when it is first found waiting, then none while it stays unchanged; the banner keeps it", async () => {
    const { dropDir, dropStatusStore, drops, jobs, pushes } = await seed();
    await writeFile(join(dropDir, "host-a.rawimg"), "RAWBYTES", "utf8");
    await drops.scanCaseDrops("c1"); // settle pass
    await drops.scanCaseDrops("c1"); // found waiting
    expect(jobs).toHaveLength(1);
    expect(await pendingOf(dropStatusStore)).toEqual(["host-a.rawimg"]);
    const pushed = pushes.length;
    for (let i = 0; i < 4; i++) await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(1);
    expect(pushes).toHaveLength(pushed);
    expect(await pendingOf(dropStatusStore)).toEqual(["host-a.rawimg"]);
  });

  it("a new file still imports while one waits, and the banner keeps the waiting one", async () => {
    const { dropDir, dropStatusStore, drops, jobs } = await seed();
    await writeFile(join(dropDir, "host-a.rawimg"), "RAWBYTES", "utf8");
    await drops.scanCaseDrops("c1");
    await drops.scanCaseDrops("c1");
    await writeFile(join(dropDir, "logons.csv"), "h\n1\n", "utf8");
    await drops.scanCaseDrops("c1"); // settle pass for the CSV
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(2);
    const status = await dropStatusStore.load("c1");
    expect(status.imported).toContain("logons.csv");
    expect(status.pendingRawInputs.map((p) => p.relpath)).toEqual(["host-a.rawimg"]);
  });

  it("a tool set to run automatically later picks the waiting file up", async () => {
    const { dropDir, drops, runTool, setTools } = await seed();
    await writeFile(join(dropDir, "host-a.rawimg"), "RAWBYTES", "utf8");
    await drops.scanCaseDrops("c1");
    await drops.scanCaseDrops("c1");
    expect(runTool).not.toHaveBeenCalled();
    setTools(
      new Map([
        ["imgtool", { id: "imgtool", binary: "", transport: "http", autoRun: true } as unknown as ToolConfig],
      ]),
    );
    await drops.scanCaseDrops("c1");
    expect(runTool).toHaveBeenCalledTimes(1);
  });

  it("a waiting file that changes is looked at again", async () => {
    const { dropDir, drops, jobs } = await seed();
    const file = join(dropDir, "host-a.rawimg");
    await writeFile(file, "RAWBYTES", "utf8");
    await drops.scanCaseDrops("c1");
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(1);
    await appendFile(file, "MORE", "utf8");
    await drops.scanCaseDrops("c1"); // changed: settles first
    await drops.scanCaseDrops("c1"); // settled: evaluated again
    expect(jobs).toHaveLength(2);
  });

  const autoTool = () =>
    new Map([
      ["imgtool", { id: "imgtool", binary: "", transport: "http", autoRun: true } as unknown as ToolConfig],
    ]);

  it("a tool switched on while the sweep runs is seen on the next poll", async () => {
    const { dropDir, dropStatusStore, drops, runTool, setTools } = await seed();
    const real = dropStatusStore.record.bind(dropStatusStore);
    dropStatusStore.record = async (...a: Parameters<typeof real>) => {
      // The file was just judged waiting; the analyst enables auto-run before the sweep ends.
      if (a[1].pendingRawInputs?.length) setTools(autoTool());
      return real(...a);
    };
    await writeFile(join(dropDir, "host-a.rawimg"), "RAWBYTES", "utf8");
    await drops.scanCaseDrops("c1"); // settle pass
    await drops.scanCaseDrops("c1"); // waiting; auto-run switched on mid-sweep
    expect(runTool).not.toHaveBeenCalled();
    await drops.scanCaseDrops("c1");
    expect(runTool).toHaveBeenCalledTimes(1);
  });

  it("a change to which tool claims the file's type, with no settings edit, is seen on the next poll", async () => {
    const { dropDir, drops, jobs, setClaimedBy } = await seed();
    await writeFile(join(dropDir, "host-a.rawimg"), "RAWBYTES", "utf8");
    await drops.scanCaseDrops("c1");
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(1);
    setClaimedBy("customimg"); // a custom tool now lists the extension
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(2);
  });

  it("a waiting file whose banner row failed to save is swept again until it is saved", async () => {
    const { dropDir, dropStatusStore, drops, jobs } = await seed();
    const real = dropStatusStore.record.bind(dropStatusStore);
    let fail = true;
    dropStatusStore.record = async (...a: Parameters<typeof real>) => {
      if (fail) throw new Error("disk full");
      return real(...a);
    };
    await writeFile(join(dropDir, "host-a.rawimg"), "RAWBYTES", "utf8");
    await drops.scanCaseDrops("c1");
    await drops.scanCaseDrops("c1"); // pending, but the banner row never reached disk
    fail = false;
    await drops.scanCaseDrops("c1"); // swept again: the row is saved now
    expect(await pendingOf(dropStatusStore)).toEqual(["host-a.rawimg"]);
    const after = jobs.length;
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(after); // and from then on it is left alone
  });
});

// #3629: the status list keeps 200 rows, and a waiting file was parked only once its own row was on
// disk — so past 200 waiting files (a host's event-log folder with no EVTX tool on auto-run) nothing
// was ever skipped and every poll swept them all again. Synthetic files only.
describe("more files waiting than the banner lists (#3629)", () => {
  const OVER = 205;
  const names = (n: number, prefix = "img") =>
    Array.from({ length: n }, (_, i) => `${prefix}-${String(i).padStart(3, "0")}.rawimg`);
  const dropAll = async (dropDir: string, list: readonly string[]) => {
    for (const n of list) await writeFile(join(dropDir, n), "RAWBYTES", "utf8");
  };

  it("one sweep, then quiet: no new job and no push; the banner lists the first 200", async () => {
    const { dropDir, dropStatusStore, drops, jobs, pushes } = await seed();
    await dropAll(dropDir, names(OVER));
    await drops.scanCaseDrops("c1"); // settle pass
    await drops.scanCaseDrops("c1"); // found waiting
    expect(jobs).toHaveLength(1);
    expect(await pendingOf(dropStatusStore)).toHaveLength(200);
    const pushed = pushes.length;
    for (let i = 0; i < 4; i++) await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(1);
    expect(pushes).toHaveLength(pushed);
  }, 30_000);

  it("after the listed 200 are run and the list is rewritten, the next poll lists the rest", async () => {
    const { dropDir, dropStatusStore, drops, jobs } = await seed();
    const all = names(OVER);
    await dropAll(dropDir, all);
    await drops.scanCaseDrops("c1");
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(1);
    // "Run tools on these files": the listed rows are run and moved out, the list rewritten.
    const listed = await pendingOf(dropStatusStore);
    for (const n of listed) await rm(join(dropDir, n));
    await dropStatusStore.record("c1", { dropPath: dropDir, imported: [], failed: [], pendingRawInputs: [] });
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(2);
    expect([...(await pendingOf(dropStatusStore))].sort()).toEqual(all.filter((n) => !listed.includes(n)));
    await drops.scanCaseDrops("c1");
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(2); // under the cap now: no stale check keeps it sweeping
  }, 30_000);

  it("past the cap, a sweep whose banner write failed is swept again until it is saved", async () => {
    const { dropDir, dropStatusStore, drops, jobs } = await seed();
    // A full list of 200 other rows is already on disk, from an earlier sweep.
    const stale = names(200, "old").map((relpath) => ({
      relpath,
      ext: ".rawimg",
      suggestedTool: null,
      configured: false,
    }));
    await dropStatusStore.record("c1", {
      dropPath: dropDir,
      imported: [],
      failed: [],
      pendingRawInputs: stale,
    });
    const real = dropStatusStore.record.bind(dropStatusStore);
    let fail = true;
    dropStatusStore.record = async (...a: Parameters<typeof real>) => {
      if (fail) throw new Error("disk full");
      return real(...a);
    };
    await dropAll(dropDir, names(OVER));
    await drops.scanCaseDrops("c1"); // settle pass
    await drops.scanCaseDrops("c1"); // waiting, but the write failed
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(2); // not parked: swept again
    fail = false;
    await drops.scanCaseDrops("c1"); // saved now
    const saved = await pendingOf(dropStatusStore);
    expect(saved).toHaveLength(200);
    expect(saved.every((n) => n.startsWith("img-"))).toBe(true);
    const after = jobs.length;
    await drops.scanCaseDrops("c1");
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(after);
  }, 30_000);

  it("a parked overflow is checked again once the stored list changes", async () => {
    const rows = names(OVER);
    let onDisk = rows.slice(0, 200);
    const parked = createDropParked(() => "/cases", {
      liveToolConfigs: () => new Map(),
      rawExtClaimed: () => true,
      resolveToolForExt: () => null,
      options: {
        dropStatusStore: {
          load: async () => ({ pendingRawInputs: onDisk.map((relpath) => ({ relpath })) }),
          prunePending: async () => false,
        },
      },
    });
    const ready = rows.map((relpath) => ({ relpath, size: 8, mtimeMs: 1 }));
    const first = await parked.check("c1", ready);
    expect(first.skip).toBe(false);
    await parked.record(
      "c1",
      first,
      rows.map((relpath) => ({ relpath })),
    );
    expect((await parked.check("c1", ready)).skip).toBe(true);
    onDisk = rows.slice(0, 150); // another writer rewrote the list
    expect((await parked.check("c1", ready)).skip).toBe(false);
  });

  // Review finding: Run tools acts only on the listed rows, so a runnable file sorted past 200
  // unrunnable ones could never be run from the banner.
  it("past the cap, a file whose tool is configured is listed ahead of files with no tool", async () => {
    const { dropDir, dropStatusStore, drops, jobs, pushes, setTools } = await seed();
    setTools(
      new Map([
        [
          "imgtool",
          { id: "imgtool", binary: "", transport: "http", autoRun: false } as unknown as ToolConfig,
        ],
      ]),
    );
    const unrunnable = Array.from({ length: 200 }, (_, i) => `a-${String(i).padStart(3, "0")}.evtx`);
    await dropAll(dropDir, [...unrunnable, "z-host.rawimg"]);
    await drops.scanCaseDrops("c1"); // settle pass
    await drops.scanCaseDrops("c1"); // found waiting
    const listed = (await dropStatusStore.load("c1")).pendingRawInputs;
    expect(listed).toHaveLength(200);
    expect(listed[0]).toMatchObject({ relpath: "z-host.rawimg", configured: true });
    // The rest are files with no tool; their order within the group is the sweep tally's (unit-tested).
    expect(listed.slice(1).every((p) => p.relpath.endsWith(".evtx") && !p.configured)).toBe(true);
    const pushed = pushes.length;
    for (let i = 0; i < 3; i++) await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(1); // the reordered list still matches the parked stamp: quiet
    expect(pushes).toHaveLength(pushed);
  }, 30_000);

  // Review finding: the prune only looks at listed rows, so a deleted unlisted file left the stamp
  // matching and the waiting total stale.
  it("past the cap, removing an unlisted file sweeps once, corrects the total, then goes quiet", async () => {
    const { dropDir, dropStatusStore, drops, jobs } = await seed();
    const all = names(201);
    await dropAll(dropDir, all);
    await drops.scanCaseDrops("c1");
    await drops.scanCaseDrops("c1");
    expect((await dropStatusStore.load("c1")).pendingCount).toBe(201);
    const listed = await pendingOf(dropStatusStore);
    const unlisted = all.find((n) => !listed.includes(n))!;
    await rm(join(dropDir, unlisted));
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(2);
    expect((await dropStatusStore.load("c1")).pendingCount).toBe(200);
    await drops.scanCaseDrops("c1");
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(2);
    await writeFile(join(dropDir, unlisted), "RAWBYTES", "utf8"); // dropped again: logged again
    await drops.scanCaseDrops("c1");
    await drops.scanCaseDrops("c1");
    const log = await readFile(join(dropDir, "drop-log.txt"), "utf8");
    expect(log.split("\n").filter((l) => l.includes("PENDING") && l.includes(unlisted))).toHaveLength(2);
  }, 30_000);

  // Windows lstat reports ENOENT through a plain file, so the ENOTDIR stand-in for a transient error is POSIX-only.
  it.skipIf(process.platform === "win32")(
    "a parked overflow file missing from the walk is a deletion only on ENOENT",
    async () => {
      const dropDir = await mkdtemp(join(tmpdir(), "dfir-drop-overflow-"));
      await writeFile(join(dropDir, "blocker"), "x", "utf8"); // lstat("blocker/...") fails with ENOTDIR
      const rows = [...names(200), "blocker/unreadable.rawimg"];
      const parked = createDropParked(() => "/cases", {
        liveToolConfigs: () => new Map(),
        rawExtClaimed: () => true,
        resolveToolForExt: () => null,
        options: {
          dropStatusStore: {
            load: async () => ({ pendingRawInputs: rows.slice(0, 200).map((relpath) => ({ relpath })) }),
            prunePending: async () => false,
          },
        },
      });
      const ready = rows.map((relpath) => ({ relpath, size: 8, mtimeMs: 1 }));
      await parked.record(
        "c1",
        await parked.check("c1", ready),
        rows.map((relpath) => ({ relpath })),
      );
      const listedOnly = ready.slice(0, 200);
      expect((await parked.check("c1", listedOnly, dropDir)).skip).toBe(true); // transient: not gone
      await rm(join(dropDir, "blocker"));
      expect((await parked.check("c1", listedOnly, dropDir)).skip).toBe(false); // ENOENT: gone
    },
  );
});

// #3635: a waiting file removed from drop/ kept its banner row, because a poll with nothing ready (or
// with only parked files left) returned before any status write. Now a listed row whose file is gone
// is dropped on the next poll, with one push and no job. Synthetic files only.
describe("a waiting file removed from the drop folder leaves the banner (#3635)", () => {
  const waitFor = async (drops: { scanCaseDrops(c: string): Promise<void> }) => {
    await drops.scanCaseDrops("c1"); // settle pass
    await drops.scanCaseDrops("c1"); // found waiting
  };

  it("a lone waiting file: its row goes, with one push and no job; later polls stay quiet", async () => {
    const { dropDir, dropStatusStore, drops, jobs, pushes } = await seed();
    await writeFile(join(dropDir, "host-a.rawimg"), "RAWBYTES", "utf8");
    await waitFor(drops);
    expect(jobs).toHaveLength(1);
    const pushed = pushes.length;
    await rm(join(dropDir, "host-a.rawimg"));
    await drops.scanCaseDrops("c1");
    expect(await pendingOf(dropStatusStore)).toEqual([]);
    expect(jobs).toHaveLength(1);
    expect(pushes).toHaveLength(pushed + 1);
    for (let i = 0; i < 3; i++) await drops.scanCaseDrops("c1");
    expect(pushes).toHaveLength(pushed + 1);
    expect(jobs).toHaveLength(1);
  });

  it("one of two waiting files: only the other stays listed, and it stays parked", async () => {
    const { dropDir, dropStatusStore, drops, jobs } = await seed();
    await writeFile(join(dropDir, "host-a.rawimg"), "RAWBYTES", "utf8");
    await writeFile(join(dropDir, "host-b.rawimg"), "RAWBYTES", "utf8");
    await waitFor(drops);
    expect(jobs).toHaveLength(1);
    await rm(join(dropDir, "host-a.rawimg"));
    await drops.scanCaseDrops("c1");
    expect(await pendingOf(dropStatusStore)).toEqual(["host-b.rawimg"]);
    for (let i = 0; i < 3; i++) await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(1);
  });

  it("a removed file dropped again is looked at, listed and logged again", async () => {
    const { dropDir, dropStatusStore, drops, jobs } = await seed();
    const file = join(dropDir, "host-a.rawimg");
    await writeFile(file, "RAWBYTES", "utf8");
    await waitFor(drops);
    await rm(file);
    await drops.scanCaseDrops("c1");
    expect(await pendingOf(dropStatusStore)).toEqual([]);
    await writeFile(file, "RAWBYTES", "utf8");
    await waitFor(drops);
    expect(jobs).toHaveLength(2);
    expect(await pendingOf(dropStatusStore)).toEqual(["host-a.rawimg"]);
    const log = await readFile(join(dropDir, "drop-log.txt"), "utf8");
    expect(log.split("\n").filter((l) => l.includes("PENDING") && l.includes("host-a.rawimg"))).toHaveLength(
      2,
    );
  });

  it("a waiting file still there, in a subfolder, is not rewritten, pushed or swept", async () => {
    const { dropDir, dropStatusStore, drops, jobs, pushes } = await seed();
    await mkdir(join(dropDir, "sub"), { recursive: true });
    await writeFile(join(dropDir, "sub", "host-b.rawimg"), "RAWBYTES", "utf8");
    await waitFor(drops);
    const before = await dropStatusStore.load("c1");
    expect(before.pendingRawInputs.map((p) => p.relpath)).toEqual([join("sub", "host-b.rawimg")]);
    const pushed = pushes.length;
    for (let i = 0; i < 3; i++) await drops.scanCaseDrops("c1");
    expect((await dropStatusStore.load("c1")).lastSweepAt).toBe(before.lastSweepAt);
    expect(pushes).toHaveLength(pushed);
    expect(jobs).toHaveLength(1);
  });

  const canDenyRead = process.platform !== "win32" && process.getuid?.() !== 0;
  it.skipIf(!canDenyRead)("a row whose file cannot be checked (not 'gone') is kept", async () => {
    const { dropDir, dropStatusStore, drops, pushes } = await seed();
    const sub = join(dropDir, "sub");
    await mkdir(sub, { recursive: true });
    await writeFile(join(sub, "host-b.rawimg"), "RAWBYTES", "utf8");
    await waitFor(drops);
    const pushed = pushes.length;
    await chmod(sub, 0o000);
    try {
      await drops.scanCaseDrops("c1");
      await drops.scanCaseDrops("c1");
    } finally {
      await chmod(sub, 0o755);
    }
    expect(await pendingOf(dropStatusStore)).toEqual(["sub/host-b.rawimg"]);
    expect(pushes).toHaveLength(pushed);
  });

  // Reconciled with #3629: past the cap the overflow is parked against the stored list, so a prune
  // that removes listed rows must force one sweep that lists the files still waiting.
  const names = (n: number) =>
    Array.from({ length: n }, (_, i) => `img-${String(i).padStart(3, "0")}.rawimg`);

  it("past the cap, removing every listed file lists the rest, then goes quiet", async () => {
    const { dropDir, dropStatusStore, drops, jobs } = await seed();
    const all = names(205);
    for (const n of all) await writeFile(join(dropDir, n), "RAWBYTES", "utf8");
    await waitFor(drops);
    expect(jobs).toHaveLength(1);
    const listed = await pendingOf(dropStatusStore);
    for (const n of listed) await rm(join(dropDir, n));
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(2);
    expect([...(await pendingOf(dropStatusStore))].sort()).toEqual(all.filter((n) => !listed.includes(n)));
    await drops.scanCaseDrops("c1");
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(2);
  }, 30_000);

  it("past the cap, removing a few listed files refills the banner from the overflow, then goes quiet", async () => {
    const { dropDir, dropStatusStore, drops, jobs } = await seed();
    const all = names(205);
    for (const n of all) await writeFile(join(dropDir, n), "RAWBYTES", "utf8");
    await waitFor(drops);
    const removed = (await pendingOf(dropStatusStore)).slice(0, 3);
    for (const n of removed) await rm(join(dropDir, n));
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(2);
    const now = await pendingOf(dropStatusStore);
    expect(now).toHaveLength(200);
    expect(now.some((n) => removed.includes(n))).toBe(false);
    await drops.scanCaseDrops("c1");
    await drops.scanCaseDrops("c1");
    expect(jobs).toHaveLength(2);
  }, 30_000);
});
