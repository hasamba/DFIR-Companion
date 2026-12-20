import { describe, it, expect, vi } from "vitest";
import { mkdtemp, mkdir, writeFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { createDropFolder, dropDirOf } from "../../src/composition/dropFolder.js";

// #3968: the sweep never imports into a closed or archived case (#3957 shows the waiting files on
// drop-status), but it returned without telling open dashboards, so the warning showed only after a
// reload. The sweep now pushes the usual drop-status change once each time the waiting set changes —
// never on an idle poll, and it still imports nothing. Synthetic files only.

async function seed() {
  const root = await mkdtemp(join(tmpdir(), "dfir-drop-closed-push-"));
  const store = new CaseStore(root);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  await store.setCaseStatus("c1", "closed");
  const dropDir = dropDirOf(store, "c1");
  await mkdir(dropDir, { recursive: true });
  const refuse = (): never => {
    throw new Error("not expected to be called");
  };
  const jobs: string[] = [];
  const pushes: string[] = [];
  const drops = createDropFolder({
    store,
    options: {
      dropStatusStore: new DropStatusStore(store),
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
    ingestStreamed: refuse,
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
  return { store, dropDir, drops, jobs, pushes };
}

const sweep = async (drops: { scanCaseDrops(c: string): Promise<void> }, n: number) => {
  for (let i = 0; i < n; i++) await drops.scanCaseDrops("c1");
};

describe("files waiting in a closed case reach open dashboards (#3968)", () => {
  it("pushes once when files start waiting, then stays quiet while nothing changes", async () => {
    const { dropDir, drops, jobs, pushes } = await seed();
    await sweep(drops, 2);
    expect(pushes).toEqual([]); // nothing waits: no push
    await writeFile(join(dropDir, "logons.csv"), "h\n1\n", "utf8");
    await drops.scanCaseDrops("c1");
    expect(pushes).toEqual(["c1"]);
    await sweep(drops, 4);
    expect(pushes).toEqual(["c1"]);
    expect(jobs).toEqual([]); // still never imports into a closed case
    expect(await readdir(dropDir)).toContain("logons.csv");
  });

  it("pushes again when the waiting set changes, including when it empties", async () => {
    const { dropDir, drops, pushes } = await seed();
    await writeFile(join(dropDir, "a.csv"), "h\n1\n", "utf8");
    await drops.scanCaseDrops("c1");
    await mkdir(join(dropDir, "host"), { recursive: true });
    await writeFile(join(dropDir, "host", "b.csv"), "h\n1\n", "utf8");
    await sweep(drops, 2);
    expect(pushes).toEqual(["c1", "c1"]);
    await writeFile(join(dropDir, ".partial"), "x", "utf8"); // ignored by the sweep: no change
    await drops.scanCaseDrops("c1");
    expect(pushes).toHaveLength(2);
    await rm(join(dropDir, "a.csv"));
    await rm(join(dropDir, "host"), { recursive: true });
    await sweep(drops, 2);
    expect(pushes).toHaveLength(3); // the warning goes away
  });

  it("an open case with nothing dropped pushes nothing", async () => {
    const { store, drops, pushes } = await seed();
    await store.setCaseStatus("c1", "open");
    await sweep(drops, 3);
    expect(pushes).toEqual([]);
  });
});
