import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { SynthMetaStore } from "../../src/analysis/synthMeta.js";
import { FindingSeverityRestoreStore } from "../../src/analysis/findingSeverityRestore.js";
import { deriveSemanticKey } from "../../src/analysis/semanticKey.js";
import { emptyState, type Finding } from "../../src/analysis/stateTypes.js";
import { POLL_TIMEOUT_MS } from "../helpers/poll.js";

// #3347: the simulation override and the finding severity restore each keep a side record next to
// the case state. A case closed while the write waited for the state lock answers 423 (#3327), and
// the side record must not land either: the next synthesis after a reopen would apply a change the
// analyst was told was refused.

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

// The grading cap rides on the stored finding as an extra mark, not a declared Finding field.
const CAP = { severityCap: { from: "High", to: "Medium", gates: ["tamper-timing"] } };
const capped = (): Finding => ({
  ...CAP,
  id: "f1",
  severity: "Medium",
  confidence: 90,
  title: "finding f1",
  description: "d",
  relatedIocs: [],
  sourceScreenshots: [],
  mitreTechniques: [],
  relatedEventIds: [],
  firstSeen: T,
  lastUpdated: T,
  status: "open",
});

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-frozen-side-"));
  const cases = new CaseStore(join(root, "cases"));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const s = emptyState("c1");
  s.findings = [capped()];
  await stateStore.save(s);
  const stateLock = new SpyLock();
  const synthMetaStore = new SynthMetaStore(cases);
  const restoreStore = new FindingSeverityRestoreStore(cases);
  const app = createApp(cases, {
    stateStore,
    stateLock,
    aiConfigured: false,
    synthMetaStore,
    findingSeverityRestoreStore: restoreStore,
  });
  return { app, cases, stateStore, stateLock, synthMetaStore, restoreStore };
}

type Ctx = Awaited<ReturnType<typeof makeApp>>;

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

/** Holds the state lock, sends the request, closes the case while it waits, then releases. */
async function closeWhileWaiting(ctx: Ctx, method: "post" | "delete", path: string, body: object) {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => (release = resolve));
  const holder = ctx.stateLock.runExclusive("c1", () => gate);
  const queued = ctx.stateLock.nextQueued();
  const agent = request(ctx.app);
  const call = agent[method](`/cases/c1${path}`)
    .send(body)
    .then((r) => r);
  try {
    await withinBudget([queued, call], "the write to queue");
    await ctx.cases.setCaseStatus("c1", "closed");
  } finally {
    release();
  }
  const [res] = await Promise.all([call, holder]);
  return res;
}

describe(
  "a refused locked write leaves its side record untouched (#3347)",
  { timeout: POLL_TIMEOUT_MS * 2 },
  () => {
    it("POST /simulation-override does not save the override", async () => {
      const ctx = await makeApp();
      const before = JSON.stringify(await ctx.stateStore.load("c1"));
      const res = await closeWhileWaiting(ctx, "post", "/simulation-override", { treatAsReal: true });
      expect(res.status, JSON.stringify(res.body)).toBe(423);
      expect(await ctx.synthMetaStore.treatAsReal("c1")).toBe(false);
      expect(JSON.stringify(await ctx.stateStore.load("c1"))).toBe(before);
    });

    it("POST /findings/f1/severity-restore does not save the restore", async () => {
      const ctx = await makeApp();
      const before = JSON.stringify(await ctx.stateStore.load("c1"));
      const res = await closeWhileWaiting(ctx, "post", "/findings/f1/severity-restore", {
        updatedBy: "Alice",
      });
      expect(res.status, JSON.stringify(res.body)).toBe(423);
      expect(await ctx.restoreStore.load("c1")).toEqual([]);
      expect(JSON.stringify(await ctx.stateStore.load("c1"))).toBe(before);
    });

    it("DELETE /findings/f1/severity-restore keeps the existing restore", async () => {
      const ctx = await makeApp();
      await ctx.restoreStore.restore("c1", "f1", { semanticKey: deriveSemanticKey(capped()), by: "Alice" });
      const records = await ctx.restoreStore.load("c1");
      const before = JSON.stringify(await ctx.stateStore.load("c1"));
      const res = await closeWhileWaiting(ctx, "delete", "/findings/f1/severity-restore", {});
      expect(res.status, JSON.stringify(res.body)).toBe(423);
      expect(await ctx.restoreStore.load("c1")).toEqual(records);
      expect(JSON.stringify(await ctx.stateStore.load("c1"))).toBe(before);
    });
  },
);
