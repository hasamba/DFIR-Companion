import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { BackupManager } from "../../src/storage/backupManager.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { POLL_TIMEOUT_MS } from "../helpers/poll.js";

// #3348: a backup restore passes the closed/archived-case gate when the request arrives, then waits
// for the case's state lock. A close from another tab does not wait for that lock, so it can land
// while the restore is queued. The restore re-checks the case inside the lock and answers 423
// without rolling the closed case back.

const T = "2026-12-01T09:00:00.000Z";

/** A real StateLock that reports each section as it is queued. */
class SpyLock extends StateLock {
  private readonly listeners: Array<() => void> = [];
  override runExclusive<T>(caseId: string, fn: () => Promise<T>): Promise<T> {
    for (const l of this.listeners.splice(0)) l();
    return super.runExclusive(caseId, fn);
  }
  nextQueued(): Promise<void> {
    return new Promise((resolve) => this.listeners.push(resolve));
  }
}

const event = (id: string): ForensicEvent => ({
  id,
  timestamp: T,
  description: `row ${id}`,
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});

/** Races `work` against the shared poll budget; the timer is cleared either way. */
async function withinBudget(work: Promise<unknown>[], what: string): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timedOut = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`timed out waiting for ${what}`)), POLL_TIMEOUT_MS);
  });
  try {
    await Promise.race([...work, timedOut]);
  } finally {
    clearTimeout(timer);
  }
}

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-frozen-wait-restore-"));
  const cases = new CaseStore(join(root, "cases"));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const backupManager = new BackupManager(cases, {
    retain: 24,
    preSynthRetain: 10,
    intervalMs: 0,
    maxBytes: 0,
  });

  // The backup holds one event; the live state gains a second one after the backup is taken.
  const backedUp = emptyState("c1");
  backedUp.forensicTimeline.push(event("e1"));
  await stateStore.save(backedUp);
  const info = await backupManager.createBackup("c1", "pre-synthesis", T);
  const changed = await stateStore.load("c1");
  changed.forensicTimeline.push(event("e2"));
  await stateStore.save(changed);

  const stateLock = new SpyLock();
  const activity = new ActivityLogStore(cases);
  const app = createApp(cases, {
    stateStore,
    stateLock,
    backupManager,
    aiConfigured: false,
    activityLogStore: activity,
  });
  return { app, cases, stateStore, stateLock, activity, filename: info.filename };
}

describe(
  "a backup restore re-checks the case after waiting for the lock (#3348)",
  { timeout: POLL_TIMEOUT_MS * 2 },
  () => {
    it("answers 423 and rolls nothing back when the case closed while the restore waited", async () => {
      const { app, cases, stateStore, stateLock, activity, filename } = await makeApp();
      const before = JSON.stringify(await stateStore.load("c1"));
      expect(before).toContain("e2");

      // Another writer (a manual event add, an enrichment save) holds the case's state lock.
      let release!: () => void;
      const gate = new Promise<void>((resolve) => (release = resolve));
      const holder = stateLock.runExclusive("c1", () => gate);

      const queued = stateLock.nextQueued();
      const call = request(app)
        .post("/cases/c1/restore-backup")
        .send({ filename })
        .then((r) => r);
      try {
        // Either the restore queues behind the held lock, or it finishes without it.
        await withinBudget([queued, call], "the restore to queue");
        // The case is closed from another tab while the restore waits.
        await cases.setCaseStatus("c1", "closed");
      } finally {
        release();
      }
      const [res] = await Promise.all([call, holder]);

      expect(res.status, JSON.stringify(res.body)).toBe(423);
      expect(String(res.body.error)).toContain("closed");
      expect(JSON.stringify(await stateStore.load("c1"))).toBe(before);
      await new Promise((r) => setTimeout(r, 20)); // let a fire-and-forget activity append land
      expect(await activity.load("c1")).toEqual([]);
    });

    it("still restores an open case that waited for the lock", async () => {
      const { app, stateStore, stateLock, filename } = await makeApp();

      let release!: () => void;
      const gate = new Promise<void>((resolve) => (release = resolve));
      const holder = stateLock.runExclusive("c1", () => gate);

      const queued = stateLock.nextQueued();
      const call = request(app)
        .post("/cases/c1/restore-backup")
        .send({ filename })
        .then((r) => r);
      try {
        await withinBudget([queued, call], "the restore to queue");
      } finally {
        release();
      }
      const [res] = await Promise.all([call, holder]);

      expect(res.status, JSON.stringify(res.body)).toBe(200);
      const ids = (await stateStore.load("c1")).forensicTimeline.map((e) => e.id);
      expect(ids).toEqual(["e1"]);
    });
  },
);
