import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { TemplateStore } from "../../src/analysis/templateStore.js";
import { IncidentTypeStore } from "../../src/analysis/incidentTypeStore.js";
import { POLL_TIMEOUT_MS } from "../helpers/poll.js";
import type { InvestigationState } from "../../src/analysis/stateTypes.js";

// #3319: applying an incident type loads and saves the whole case. It must do that inside the
// per-case state lock, like every other analyst write, or a locked write landing at the same moment
// (a synthesis result, an Attack Path edit) is silently lost.

/** A real StateLock that also reports each section queued for a case, and whether one is running. */
class SpyLock extends StateLock {
  readonly queued: string[] = [];
  private readonly listeners: Array<() => void> = [];
  active = 0;
  override runExclusive<T>(caseId: string, fn: () => Promise<T>): Promise<T> {
    this.queued.push(caseId);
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

async function makeApp(stateStoreFor?: (store: CaseStore, lock: SpyLock) => StateStore) {
  const root = await mkdtemp(join(tmpdir(), "dfir-itype-lock-"));
  const store = new CaseStore(join(root, "cases"));
  const stateLock = new SpyLock();
  const stateStore = stateStoreFor ? stateStoreFor(store, stateLock) : new StateStore(store);
  const incidentTypeStore = new IncidentTypeStore(store, join(root, "incident-types"));
  const app = createApp(store, {
    stateStore,
    stateLock,
    aiConfigured: false,
    templateStore: new TemplateStore(join(root, "templates")),
    incidentTypeStore,
  });
  return { app, stateStore, stateLock, incidentTypeStore };
}

const createBody = (extra: Record<string, unknown> = {}) => ({
  caseId: "c1",
  name: "n",
  investigator: "i",
  aiProvider: null,
  ...extra,
});

const hasRansomwareQuestion = (s: InvestigationState) =>
  s.keyQuestions.some((q) => q.question.includes("Was data exfiltrated before encryption"));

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
  "POST /cases/:id/incident-type under the case state lock (#3319)",
  { timeout: POLL_TIMEOUT_MS * 2 },
  () => {
    it("keeps a concurrent locked write and the applied type", async () => {
      const { app, stateStore, stateLock, incidentTypeStore } = await makeApp();
      await request(app).post("/cases").send(createBody());

      // Another writer (an analyst edit, a synthesis result) holds the lock: it has loaded the case
      // and is about to save its change.
      let release!: () => void;
      const gate = new Promise<void>((resolve) => (release = resolve));
      let loaded!: () => void;
      const hasLoaded = new Promise<void>((resolve) => (loaded = resolve));
      const other = stateLock.runExclusive("c1", async () => {
        const s = await stateStore.load("c1");
        loaded();
        await gate;
        await stateStore.save({ ...s, attackerPath: "Analyst-edited path" });
      });
      await hasLoaded;

      const queued = stateLock.nextQueued();
      const apply = request(app)
        .post("/cases/c1/incident-type")
        .send({ typeId: "ransomware" })
        .then((r) => r);
      // Either the apply queues behind the held lock (fixed) or it finishes without it (the bug).
      try {
        await withinBudget([queued, apply], "the apply to queue or finish");
      } finally {
        release(); // always unwind the held lock, or a timeout strands the request
      }
      const [res] = await Promise.all([apply, other]);

      expect(res.status).toBe(200);
      const state = await stateStore.load("c1");
      expect(state.attackerPath).toBe("Analyst-edited path");
      expect(hasRansomwareQuestion(state)).toBe(true);
      expect((await incidentTypeStore.loadRecord("c1")).typeId).toBe("ransomware");
    });

    it("saves the type record inside the same section as the questions", async () => {
      const { app, stateLock, incidentTypeStore } = await makeApp();
      await request(app).post("/cases").send(createBody());
      const insideAtRecord: boolean[] = [];
      const saveRecord = incidentTypeStore.saveRecord.bind(incidentTypeStore);
      incidentTypeStore.saveRecord = async (...args: Parameters<typeof saveRecord>) => {
        insideAtRecord.push(stateLock.active > 0);
        return saveRecord(...args);
      };
      await request(app).post("/cases/c1/incident-type").send({ typeId: "bec", replace: true });
      expect(insideAtRecord).toEqual([true]);
    });
  },
);

describe("POST /cases seeding under the case state lock (#3319)", () => {
  it("seeds the template and the incident type inside the lock, template first", async () => {
    const seededOutside: string[] = [];
    let lock!: SpyLock;
    class Recording extends StateStore {
      override async save(state: InvestigationState): Promise<void> {
        // The seeding saves are the ones that put key questions on the fresh case.
        if (state.keyQuestions.length && lock.active === 0) seededOutside.push(state.caseId);
        return super.save(state);
      }
    }
    const { app, stateStore } = await makeApp((store, l) => {
      lock = l;
      return new Recording(store);
    });
    const res = await request(app)
      .post("/cases")
      .send(createBody({ templateId: "web-intrusion", incidentTypeId: "ransomware" }));
    expect(res.status).toBe(201);
    expect(res.body.seedError).toBeUndefined();
    expect(seededOutside).toEqual([]);
    const state = await stateStore.load("c1");
    expect(state.keyQuestions.some((q) => q.question.includes("web application"))).toBe(true);
    expect(hasRansomwareQuestion(state)).toBe(true);
  });
});
