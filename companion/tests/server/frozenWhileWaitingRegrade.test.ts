import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import type { Express } from "express";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { IncidentTypeStore } from "../../src/analysis/incidentTypeStore.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { TaggerStore } from "../../src/analysis/taggerStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { HuntInventoryStore } from "../../src/analysis/huntInventoryStore.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { POLL_TIMEOUT_MS } from "../helpers/poll.js";

// #3349: the tagger run and the hunt re-grade pass the closed/archived-case gate when the request
// arrives, then wait for the case's state lock. A close from another tab does not take that lock, so
// it can land while they wait. Both re-check the case inside the lock and answer 423 without
// re-grading anything, like the Sigma re-grade. Only a running import finishes on a closed case.

const T = "2026-12-01T09:00:00.000Z";

const RULES = `svc:
  description: Windows service installed
  any:
    - { field: message, contains: ['7045'] }
  tags: ['win-service', 'persistence']
  mitre: ['T1543']
  severity: High
`;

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

const event = (id: string, message: string, severity: ForensicEvent["severity"]): ForensicEvent => ({
  id,
  timestamp: T,
  description: message,
  message,
  severity,
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-frozen-wait-regrade-"));
  const cases = new CaseStore(join(root, "cases"));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  await stateStore.save({
    ...emptyState("c1"),
    forensicTimeline: [event("e1", "A new service was installed 7045", "Low"), event("e2", "beacon", "High")],
  });
  const rulesPath = join(root, "default-tags.yaml");
  await writeFile(rulesPath, RULES);
  const stateLock = new SpyLock();
  const activity = new ActivityLogStore(cases);
  const tagsStore = new TagsStore(cases);
  const incidentTypeStore = new IncidentTypeStore(cases, join(root, "incident-types"));
  const inventoryStore = new HuntInventoryStore(cases);
  const app = createApp(cases, {
    stateStore,
    stateLock,
    aiConfigured: false,
    activityLogStore: activity,
    incidentTypeStore,
    tagsStore,
    taggerStore: new TaggerStore(join(root, "user-tags.yaml"), [rulesPath]),
    superTimelineStore: new SuperTimelineStore(cases),
    huntGradingDeps: {
      stateStore,
      inventoryStore,
      incidentTypeStore,
      veloHuntStore: { list: async () => [] },
    },
  });
  return { app, cases, stateStore, stateLock, activity, tagsStore, incidentTypeStore, inventoryStore };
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

/** Hold the state lock, send the request, close the case while it waits, then release the lock. */
async function postWhileClosing(app: Express, cases: CaseStore, stateLock: SpyLock, path: string) {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => (release = resolve));
  const holder = stateLock.runExclusive("c1", () => gate);
  const queued = stateLock.nextQueued();
  const call = request(app)
    .post(`/cases/c1${path}`)
    .send({})
    .then((r) => r);
  try {
    await withinBudget([queued, call], "the re-grade to queue");
    await cases.setCaseStatus("c1", "closed");
  } finally {
    release();
  }
  const [res] = await Promise.all([call, holder]);
  return res;
}

describe(
  "a re-grade re-checks the case after waiting for the lock (#3349)",
  { timeout: POLL_TIMEOUT_MS * 2 },
  () => {
    it("POST /tagger/run answers 423 and tags nothing when the case closed while it waited", async () => {
      const { app, cases, stateStore, stateLock, activity, tagsStore } = await makeApp();
      const before = JSON.stringify(await stateStore.load("c1"));

      const res = await postWhileClosing(app, cases, stateLock, "/tagger/run");

      expect(res.status, JSON.stringify(res.body)).toBe(423);
      expect(String(res.body.error)).toContain("closed");
      expect(JSON.stringify(await stateStore.load("c1"))).toBe(before);
      expect(await tagsStore.load("c1")).toEqual([]);
      await new Promise((r) => setTimeout(r, 20)); // let a fire-and-forget activity append land
      expect(await activity.load("c1")).toEqual([]);
    });

    it("POST /hunt/regrade answers 423 and re-grades nothing when the case closed while it waited", async () => {
      const { app, cases, stateStore, stateLock, activity, incidentTypeStore, inventoryStore } =
        await makeApp();
      await incidentTypeStore.saveRecord("c1", "threat-hunt");
      const before = JSON.stringify(await stateStore.load("c1"));
      const inventoryBefore = JSON.stringify(await inventoryStore.load("c1"));

      const res = await postWhileClosing(app, cases, stateLock, "/hunt/regrade");

      expect(res.status, JSON.stringify(res.body)).toBe(423);
      expect(String(res.body.error)).toContain("closed");
      expect(JSON.stringify(await stateStore.load("c1"))).toBe(before);
      expect(JSON.stringify(await inventoryStore.load("c1"))).toBe(inventoryBefore);
      await new Promise((r) => setTimeout(r, 20));
      expect(await activity.load("c1")).toEqual([]);
    });
  },
);
