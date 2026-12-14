import { describe, it, expect, vi } from "vitest";
import { mkdtemp, mkdir, writeFile, appendFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { createDropFolder, dropDirOf } from "../../src/composition/dropFolder.js";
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
