// #3187: a restore is all or nothing. It writes the backup's side files first, replaces the database
// last (that step is atomic on its own), and puts every side file back when anything fails — so a
// failed restore never leaves the database and its side files from two different points in time.
// When even the rollback fails, the error says which files were and were not restored, and the route
// writes a backup-restore-failed activity entry because the case was left changed.
import { afterEach, describe, it, expect, vi } from "vitest";
import { mkdtemp, readFile, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { BackupManager, type BackupManagerDeps } from "../../src/storage/backupManager.js";
import { atomicWrite } from "../../src/storage/atomicWrite.js";
import { RestorePartialError } from "../../src/storage/backupRestoreRollback.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { createApp } from "../../src/server.js";

const CFG = { retain: 24, preSynthRetain: 10, intervalMs: 0, maxBytes: 0 };
const eio = (): NodeJS.ErrnoException => Object.assign(new Error("EIO: i/o error"), { code: "EIO" });

afterEach(() => vi.restoreAllMocks());

/** A case backed up at OLD, then moved on to NEW. Returns the live side files at NEW. */
async function seed(opts: { scopeInBackupOnly?: boolean } = {}) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-restore-atomic-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "alice", aiProvider: null });
  const stateDir = cases.stateDir("c1");
  const state = new StateStore(cases);
  const put = (name: string, value: unknown) => writeFile(join(stateDir, name), JSON.stringify(value));
  await state.save({ ...emptyState("c1"), lastSummary: "OLD" });
  await put("false-positive.json", [{ id: "fp-old" }]);
  await put("comments.json", [{ id: "c-old" }]);
  await put("notebook.json", { notes: "old" });
  if (opts.scopeInBackupOnly) await put("scope.json", { start: "2026-01-01" });
  const backup = await new BackupManager(cases, CFG).createBackup(
    "c1",
    "scheduled",
    "2026-07-01T00:00:00.000Z",
  );

  await state.save({ ...(await state.load("c1")), lastSummary: "NEW" });
  await writeFile(join(stateDir, "false-positive.json"), '[ {"id": "fp-new"} ]'); // odd spacing: bytes must survive
  await put("comments.json", [{ id: "c-new" }]);
  await put("notebook.json", { notes: "new" });
  if (opts.scopeInBackupOnly) await unlink(join(stateDir, "scope.json"));
  const live = await snapshot(stateDir);
  return { cases, state, stateDir, filename: backup.filename, live };
}

const SIDE = ["false-positive.json", "comments.json", "notebook.json", "scope.json"];

async function snapshot(stateDir: string): Promise<Record<string, string | null>> {
  const out: Record<string, string | null> = {};
  for (const name of SIDE) out[name] = await readFile(join(stateDir, name), "utf8").catch(() => null);
  return out;
}

/** atomicWrite that always fails for `name`, and fails `alsoFail` from its second write on (the rollback). */
function failingWrite(name: string, alsoFail?: string): BackupManagerDeps {
  const seen = new Map<string, number>();
  return {
    atomicWrite: async (path, content) => {
      const count = (seen.get(path) ?? 0) + 1;
      seen.set(path, count);
      if (path.endsWith(name)) throw eio();
      if (alsoFail && path.endsWith(alsoFail) && count > 1) throw eio();
      await atomicWrite(path, content);
    },
  };
}

describe("restoreBackup is all or nothing (#3187)", () => {
  it("a side file that fails to write rolls everything back", async () => {
    const { cases, state, stateDir, filename, live } = await seed();
    const mgr = new BackupManager(cases, CFG, failingWrite("comments.json"));
    await expect(mgr.restoreBackup("c1", filename)).rejects.toThrow(/left unchanged/);
    expect((await state.load("c1")).lastSummary).toBe("NEW");
    expect(await snapshot(stateDir)).toEqual(live);
  });

  it("a side file the restore created is removed on rollback", async () => {
    const { cases, stateDir, filename, live } = await seed({ scopeInBackupOnly: true });
    expect(live["scope.json"]).toBeNull();
    const mgr = new BackupManager(cases, CFG, failingWrite("comments.json"));
    await expect(mgr.restoreBackup("c1", filename)).rejects.toThrow();
    expect(await snapshot(stateDir)).toEqual(live);
  });

  it("a failed database step puts every side file back", async () => {
    const { cases, state, stateDir, filename, live } = await seed();
    const real = caseSqliteWorker.request.bind(caseSqliteWorker);
    vi.spyOn(caseSqliteWorker, "request").mockImplementation(((msg: { op: string }) =>
      msg.op === "restoreDatabase"
        ? Promise.reject(new Error("ENOSPC: no space left"))
        : real(msg as Parameters<typeof real>[0])) as typeof caseSqliteWorker.request);
    await expect(new BackupManager(cases, CFG).restoreBackup("c1", filename)).rejects.toThrow(/ENOSPC/);
    vi.restoreAllMocks();
    expect((await state.load("c1")).lastSummary).toBe("NEW");
    expect(await snapshot(stateDir)).toEqual(live);
  });

  it("a rollback that fails too reports which files were and were not restored", async () => {
    const { cases, filename } = await seed();
    const mgr = new BackupManager(cases, CFG, failingWrite("notebook.json", "comments.json"));
    const err = await mgr.restoreBackup("c1", filename).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(RestorePartialError);
    const partial = err as RestorePartialError;
    expect(partial.partial).toBe(true);
    expect(partial.restored).toEqual(["comments.json"]);
    expect(partial.notRestored).toEqual(expect.arrayContaining(["false-positive.json", "notebook.json"]));
    expect(partial.notRestored).not.toContain("comments.json");
  });

  it("a successful restore still restores everything", async () => {
    const { cases, state, stateDir, filename } = await seed();
    const out = await new BackupManager(cases, CFG).restoreBackup("c1", filename);
    expect(out.restored).toEqual(expect.arrayContaining(["investigation.sqlite", "comments.json"]));
    expect((await state.load("c1")).lastSummary).toBe("OLD");
    expect(JSON.parse(await readFile(join(stateDir, "comments.json"), "utf8"))).toEqual([{ id: "c-old" }]);
  });
});

describe("POST /cases/:id/restore-backup when the restore fails (#3187)", () => {
  async function failedEntries(log: ActivityLogStore, waitMs: number) {
    const deadline = Date.now() + waitMs;
    for (;;) {
      const found = (await log.load("c1")).filter((e) => e.action.startsWith("backup-restore"));
      if (found.length > 0 || Date.now() >= deadline) return found;
      await new Promise((r) => setTimeout(r, 10));
    }
  }

  async function post(deps: BackupManagerDeps) {
    const seeded = await seed();
    const activityLogStore = new ActivityLogStore(seeded.cases);
    const app = createApp(seeded.cases, {
      backupManager: new BackupManager(seeded.cases, CFG, deps),
      activityLogStore,
    });
    const res = await request(app).post("/cases/c1/restore-backup").send({ filename: seeded.filename });
    return { res, activityLogStore, filename: seeded.filename };
  }

  it("writes no entry when the restore was fully undone", async () => {
    const { res, activityLogStore } = await post(failingWrite("comments.json"));
    expect(res.status).toBe(500);
    expect(await failedEntries(activityLogStore, 200)).toEqual([]);
  });

  it("writes a backup-restore-failed entry when the case was left changed", async () => {
    const { res, activityLogStore, filename } = await post(failingWrite("notebook.json", "comments.json"));
    expect(res.status).toBe(500);
    const entries = await failedEntries(activityLogStore, 2000);
    expect(entries).toHaveLength(1);
    expect(entries[0].action).toBe("backup-restore-failed");
    expect(entries[0].category).toBe("settings");
    expect(entries[0].detail).toContain(filename);
    expect(entries[0].detail).toContain("comments.json");
  });
});
