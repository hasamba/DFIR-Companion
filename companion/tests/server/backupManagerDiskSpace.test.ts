// #3696: a backup whose database copy cannot fit on the disk must fail at once, before the SQLite
// worker reads a multi-GB case for minutes only to hit a full disk at the end.
import { describe, it, expect, vi, afterEach } from "vitest";
import { mkdtemp, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { BackupManager, type BackupManagerDeps } from "../../src/storage/backupManager.js";
import { BackupDiskSpaceError, BACKUP_DISK_HEADROOM_BYTES } from "../../src/storage/backupDiskSpace.js";
import { caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState } from "../../src/analysis/stateTypes.js";

const CFG = { retain: 24, preSynthRetain: 10, intervalMs: 0, maxBytes: 0 };
const T = "2026-07-01T00:00:00.000Z";

async function setup(deps: BackupManagerDeps = {}) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-backup-space-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "alice", aiProvider: null });
  await new StateStore(cases).save({ ...emptyState("c1"), lastSummary: "s" });
  return { cases, mgr: new BackupManager(cases, CFG, deps) };
}

afterEach(() => vi.restoreAllMocks());

describe("backup free-space check (#3696)", () => {
  it("refuses the backup before any database copy when the disk is too full", async () => {
    const probed: string[] = [];
    const { mgr } = await setup({
      freeBytes: async (dir) => {
        probed.push(dir);
        return 1024; // far below the database plus the headroom
      },
    });
    const worker = vi.spyOn(caseSqliteWorker, "request");
    const err = await mgr.createBackup("c1", "pre-synthesis", T).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(BackupDiskSpaceError);
    expect((err as BackupDiskSpaceError).freeBytes).toBe(1024);
    expect((err as BackupDiskSpaceError).neededBytes).toBeGreaterThan(BACKUP_DISK_HEADROOM_BYTES);
    expect((err as Error).message).toMatch(/not enough free disk space/);
    expect(worker.mock.calls.filter(([r]) => (r as { op?: string }).op === "backupDatabase")).toEqual([]);
    expect(probed).toEqual([mgr.backupDir("c1")]);
    expect(await readdir(mgr.backupDir("c1"))).toEqual([]);
  });

  it("goes ahead when the copy fits", async () => {
    const { mgr } = await setup({ freeBytes: async () => 100 * 1024 ** 3 });
    const info = await mgr.createBackup("c1", "pre-synthesis", T);
    expect(info.trigger).toBe("pre-synthesis");
  });

  it("goes ahead when free space cannot be read — a failed probe never blocks a backup", async () => {
    const { mgr } = await setup({ freeBytes: async () => undefined });
    const info = await mgr.createBackup("c1", "scheduled", T);
    expect(info.trigger).toBe("scheduled");
  });

  it("the default probe reads the real disk and lets a small case back up", async () => {
    const { mgr } = await setup();
    const info = await mgr.createBackup("c1", "scheduled", T);
    expect(info.sizeBytes).toBeGreaterThan(0);
  });
});
