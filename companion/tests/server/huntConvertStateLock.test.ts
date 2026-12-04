import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { IncidentTypeStore } from "../../src/analysis/incidentTypeStore.js";
import { POLL_TIMEOUT_MS } from "../helpers/poll.js";

// #3329: "Convert to incident" checks the case's type, saves the converted state and saves the new
// type record. All three must happen in one section under the case state lock, like the incident-
// type apply (#3319), or a concurrent apply can leave the record naming one type while the case
// holds the other's questions.

/** A real StateLock that also reports each queued section, and whether one is running. */
class SpyLock extends StateLock {
  private readonly listeners: Array<() => void> = [];
  active = 0;
  override runExclusive<T>(caseId: string, fn: () => Promise<T>): Promise<T> {
    for (const l of this.listeners.splice(0)) l();
    return super.runExclusive(caseId, async () => {
      this.active += 1;
      try {
        return await fn();
      } finally {
        this.active -= 1;
      }
    });
  }
  /** Resolves when the next section is queued. */
  nextQueued(): Promise<void> {
    return new Promise((resolve) => this.listeners.push(resolve));
  }
}

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-hunt-convert-lock-"));
  const store = new CaseStore(join(root, "cases"));
  const stateLock = new SpyLock();
  const stateStore = new StateStore(store);
  const incidentTypeStore = new IncidentTypeStore(store, join(root, "incident-types"));
  const app = createApp(store, { stateStore, stateLock, aiConfigured: false, incidentTypeStore });
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  await incidentTypeStore.saveRecord("c1", "threat-hunt");
  return { app, stateLock, incidentTypeStore };
}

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

// poll.ts requires the test timeout to exceed the poll budget it waits on.
describe(
  "POST /cases/:id/hunt/convert-to-incident under the case state lock (#3329)",
  { timeout: POLL_TIMEOUT_MS * 2 },
  () => {
    it("saves the type record inside the same section as the converted state", async () => {
      const { app, stateLock, incidentTypeStore } = await makeApp();
      const insideAtRecord: boolean[] = [];
      const saveRecord = incidentTypeStore.saveRecord.bind(incidentTypeStore);
      incidentTypeStore.saveRecord = async (...args: Parameters<typeof saveRecord>) => {
        insideAtRecord.push(stateLock.active > 0);
        return saveRecord(...args);
      };
      const res = await request(app).post("/cases/c1/hunt/convert-to-incident").send({});
      expect(res.status).toBe(200);
      expect(insideAtRecord).toEqual([true]);
    });

    it("re-reads the type inside the lock: a case an apply moved off the hunt is refused", async () => {
      const { app, stateLock, incidentTypeStore } = await makeApp();

      // A concurrent incident-type apply holds the lock and is about to switch the case to ransomware.
      let release!: () => void;
      const gate = new Promise<void>((resolve) => (release = resolve));
      let entered!: () => void;
      const hasEntered = new Promise<void>((resolve) => (entered = resolve));
      const apply = stateLock.runExclusive("c1", async () => {
        entered();
        await gate;
        await incidentTypeStore.saveRecord("c1", "ransomware");
      });
      await hasEntered;

      const queued = stateLock.nextQueued();
      const convert = request(app)
        .post("/cases/c1/hunt/convert-to-incident")
        .send({})
        .then((r) => r);
      try {
        await withinBudget([queued, convert], "the conversion to queue or finish");
      } finally {
        release(); // always unwind the held lock, or a timeout strands the request
      }
      const [res] = await Promise.all([convert, apply]);

      expect(res.status).toBe(409);
      const record = await incidentTypeStore.loadRecord("c1");
      expect(record.typeId).toBe("ransomware");
      expect(record.convertedFrom).toBeUndefined();
    });
  },
);
