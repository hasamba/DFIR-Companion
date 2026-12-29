import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { caseSqliteWorker } from "../../src/analysis/caseSqliteWorker.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { BackupManager, type BackupTrigger } from "../../src/storage/backupManager.js";
import {
  createScheduledBackupRunner,
  startScheduledBackups,
} from "../../src/composition/scheduledBackups.js";
import { startMaintenanceTasks } from "../../src/composition/maintenanceTasks.js";
import { CustodyStore } from "../../src/analysis/custody.js";
import type { Notifier } from "../../src/integrations/notify/notifyDispatch.js";

// #4351: the interval backup looked for state/investigation.json, which nothing has written since the
// case data moved to SQLite, so it never ran for a current case.

const HOUR = 3_600_000;
const CFG = { retain: 24, preSynthRetain: 10, intervalMs: HOUR, maxBytes: 0 };

const event = (id: string): ForensicEvent => ({
  id,
  timestamp: "2026-06-01T10:00:00.000Z",
  description: `event ${id}`,
  severity: "Medium",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});

async function setup(...caseIds: string[]) {
  const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-sched-backup-")));
  const states = new StateStore(store);
  for (const caseId of caseIds) {
    await store.createCase({ caseId, name: caseId, investigator: "alice", aiProvider: "mock" });
    await states.save({ ...emptyState(caseId), forensicTimeline: [event("e1")] });
  }
  const manager = new BackupManager(store, CFG);
  let clock = 0;
  const runner = (m: BackupManager = manager) =>
    createScheduledBackupRunner({ store, backupManager: m, log: () => undefined, now: () => clock });
  const triggers = async (caseId: string): Promise<BackupTrigger[]> =>
    (await manager.listBackups(caseId)).map((b) => b.trigger);
  return { store, states, manager, runner, triggers, advance: (ms: number) => void (clock += ms) };
}

afterEach(() => vi.useRealTimers());

describe("interval backups of a SQLite case (#4351)", () => {
  it("backs up a case that has no investigation.json, once per change", async () => {
    const t = await setup("c1");
    await expect(stat(join(t.store.stateDir("c1"), "investigation.json"))).rejects.toThrow();
    const run = t.runner();
    await run();
    expect(await t.triggers("c1")).toEqual(["scheduled"]);
    // Idle ticks: neither the backup itself nor a read may look like a change.
    await t.states.load("c1");
    t.advance(HOUR);
    await run();
    t.advance(HOUR);
    await run();
    expect(await t.triggers("c1")).toHaveLength(1);

    await t.states.save({ ...emptyState("c1"), forensicTimeline: [event("e1"), event("e2")] });
    t.advance(HOUR);
    await run();
    expect(await t.triggers("c1")).toHaveLength(2);
  });

  it("sees an edit to an analyst file beside the database", async () => {
    const t = await setup("c1");
    const run = t.runner();
    await run();
    await writeFile(join(t.store.stateDir("c1"), "comments.json"), "[]");
    t.advance(HOUR);
    await run();
    expect(await t.triggers("c1")).toHaveLength(2);
  });

  it("sees a write that is still only in the write-ahead log", async () => {
    const t = await setup("c1");
    const run = t.runner();
    await run();
    const dbPath = t.states.databasePath("c1");
    const reader = new (loadDatabaseSync())(dbPath, { readOnly: true });
    try {
      reader.exec("BEGIN");
      reader.prepare("SELECT COUNT(*) AS n FROM entities").get();
      const before = (await stat(dbPath)).mtimeMs;
      await t.states.save({ ...emptyState("c1"), forensicTimeline: [event("e1"), event("e2")] });
      expect((await stat(dbPath)).mtimeMs).toBe(before);
      t.advance(HOUR);
      await run();
    } finally {
      reader.close();
    }
    const [newest] = await t.manager.listBackups("c1");
    const copy = join(t.manager.backupDir("c1"), newest.filename.replace(/json$/, "investigation.sqlite"));
    const db = new (loadDatabaseSync())(copy, { readOnly: true });
    const row = db.prepare("SELECT COUNT(*) AS n FROM entities WHERE kind = 'forensicTimeline'").get();
    db.close();
    expect((row as { n: number }).n).toBe(2);
  });

  it("does not copy an unchanged case again after a restart", async () => {
    const t = await setup("c1");
    await t.runner()();
    await caseSqliteWorker.request({ op: "ensureDatabase", dbPath: t.states.databasePath("c1") });
    await t.runner(new BackupManager(t.store, CFG))();
    expect(await t.triggers("c1")).toHaveLength(1);
  });

  it("counts a pre-synthesis backup of the same state", async () => {
    const t = await setup("c1");
    await t.manager.createBackup("c1", "pre-synthesis");
    await t.runner()();
    expect(await t.triggers("c1")).toEqual(["pre-synthesis"]);
  });

  it.each([
    [
      "has no change mark",
      async (dir: string, name: string) => {
        const { stateMark: _dropped, ...old } = JSON.parse(await readFile(join(dir, name), "utf8"));
        await writeFile(join(dir, name), JSON.stringify(old));
      },
    ],
    [
      "lost its database copy",
      (dir: string, name: string) => rm(join(dir, name.replace(/json$/, "investigation.sqlite"))),
    ],
    ["is damaged", (dir: string, name: string) => writeFile(join(dir, name), "{")],
  ])("backs up again when the newest backup %s", async (_label, damage) => {
    const t = await setup("c1");
    const { filename } = await t.manager.createBackup("c1", "scheduled", "2026-06-01T00:00:00.000Z");
    await damage(t.manager.backupDir("c1"), filename);
    await t.runner()();
    expect(await t.triggers("c1")).toHaveLength(2);
  });

  it("ignores a leftover investigation.json or tags.json, which a backup of the database skips", async () => {
    const t = await setup("c1");
    await t.runner()();
    await writeFile(join(t.store.stateDir("c1"), "investigation.json"), "{}");
    expect(await t.manager.hasChangedSinceBackup("c1")).toBe(false);
  });

  it("skips a case with no state at all", async () => {
    const t = await setup();
    await t.store.createCase({ caseId: "c1", name: "n", investigator: "alice", aiProvider: "mock" });
    await t.runner()();
    await expect(readdir(t.manager.backupDir("c1"))).rejects.toThrow();
  });
});

describe("interval backups stay in the background (#4351)", () => {
  function spied(t: Awaited<ReturnType<typeof setup>>, costMs: number, failing?: string) {
    const calls: string[] = [];
    vi.spyOn(t.manager, "createBackup").mockImplementation(async (caseId) => {
      calls.push(caseId);
      t.advance(costMs);
      if (caseId === failing) throw new Error("cannot back up");
      return { prune: { overBudget: false } } as Awaited<ReturnType<BackupManager["createBackup"]>>;
    });
    return calls;
  }

  it("one failing case does not stop the others", async () => {
    const t = await setup("c1", "c2");
    const calls = spied(t, 1, "c1");
    await t.runner()();
    expect(calls.sort()).toEqual(["c1", "c2"]);
  });

  it("stops at a tenth of the interval, waits ten times what it spent, then takes the next case", async () => {
    const t = await setup("c1", "c2");
    const calls = spied(t, 18 * 60_000, "c1"); // an 18-minute copy
    const run = t.runner();
    await run();
    expect(calls).toHaveLength(1);
    t.advance(HOUR);
    await run();
    expect(calls).toHaveLength(1);
    t.advance(2 * HOUR);
    await run();
    expect(new Set(calls)).toEqual(new Set(["c1", "c2"])); // the failing case did not go first again
  });

  it("spends the budget on copies only, so slow checks never keep a later case waiting", async () => {
    const t = await setup("c1", "c2", "c3");
    const calls = spied(t, 1);
    vi.spyOn(t.store, "listCases").mockImplementation(async () => {
      t.advance(HOUR);
      return CaseStore.prototype.listCases.call(t.store);
    });
    vi.spyOn(t.manager, "hasChangedSinceBackup").mockImplementation(async (caseId) => {
      t.advance(HOUR);
      return caseId === "c1";
    });
    await t.runner()();
    expect(calls).toEqual(["c1"]);
  });

  it("arms no timer for an interval that is not a number, and caps one a timer cannot hold", async () => {
    const t = await setup();
    const timer = vi.spyOn(globalThis, "setInterval");
    const start = (intervalMs: number): void =>
      startScheduledBackups({
        store: t.store,
        backupManager: new BackupManager(t.store, { ...CFG, intervalMs }),
        log: () => undefined,
      });
    try {
      start(Number("15s"));
      start(0);
      expect(timer).not.toHaveBeenCalled();
      start(1e12);
      expect(timer.mock.calls[0][1]).toBe(2 ** 31 - 1);
    } finally {
      timer.mockRestore();
    }
  });

  it("does not start a second run while one is going", async () => {
    const t = await setup("c1");
    const calls = spied(t, 1);
    const run = t.runner();
    await Promise.all([run(), run()]);
    expect(calls).toEqual(["c1"]);
  });
});

it("the server's timer makes the backup (#4351)", async () => {
  const t = await setup("c1");
  vi.stubEnv("DFIR_STATE_BACKUP_INTERVAL_MS", "50");
  try {
    startMaintenanceTasks({
      store: t.store,
      custodyStore: new CustodyStore(t.store),
      notifier: { dispatch: async () => {} } as unknown as Notifier,
      dashboardBaseUrl: "http://localhost:4773",
    });
    await vi.waitFor(async () => expect(await t.triggers("c1")).toContain("scheduled"), 10_000);
  } finally {
    vi.unstubAllEnvs();
  }
});
