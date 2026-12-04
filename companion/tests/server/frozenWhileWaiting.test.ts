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
import { SynthMetaStore } from "../../src/analysis/synthMeta.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { FindingSeverityRestoreStore } from "../../src/analysis/findingSeverityRestore.js";
import { emptyState, type Finding, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { POLL_TIMEOUT_MS } from "../helpers/poll.js";

// #3327: a locked analyst write passes the closed/archived-case gate when the request arrives, then
// waits for the case's state lock. A close from another tab does not wait for that lock, so it can
// land while the write is queued. Every locked analyst write re-checks the case inside the lock and
// answers 423 without writing anything.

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

const finding = (id: string, extra: Record<string, unknown> = {}): Finding => ({
  id,
  severity: "Medium",
  confidence: 90,
  title: `finding ${id}`,
  description: "d",
  relatedIocs: [],
  sourceScreenshots: [],
  mitreTechniques: [],
  relatedEventIds: [],
  firstSeen: T,
  lastUpdated: T,
  status: "open",
  ...extra,
});

const event = (id: string): ForensicEvent => ({
  id,
  timestamp: T,
  description: "row",
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});

async function makeApp() {
  const root = await mkdtemp(join(tmpdir(), "dfir-frozen-wait-"));
  const cases = new CaseStore(join(root, "cases"));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const s = emptyState("c1");
  s.forensicTimeline.push(event("e1"));
  s.findings = [
    finding("f1", { severityCap: { from: "High", to: "Medium", gates: ["tamper-timing"] } }),
    finding("f2"),
  ];
  s.iocs = [
    { id: "i1", type: "ip", value: "203.0.113.7", firstSeen: T, sourceScreenshots: [] },
    { id: "i2", type: "ip", value: "203.0.113.8", firstSeen: T, sourceScreenshots: [] },
  ] as unknown as typeof s.iocs;
  s.keyQuestions = [
    { id: "q1", question: "How did they get in?", status: "unknown", answer: "", pointer: "" },
  ];
  await stateStore.save(s);
  const stateLock = new SpyLock();
  const activity = new ActivityLogStore(cases);
  const incidentTypeStore = new IncidentTypeStore(cases, join(root, "incident-types"));
  const app = createApp(cases, {
    stateStore,
    stateLock,
    aiConfigured: false,
    templateStore: new TemplateStore(join(root, "templates")),
    incidentTypeStore,
    synthMetaStore: new SynthMetaStore(cases),
    findingSeverityRestoreStore: new FindingSeverityRestoreStore(cases),
    activityLogStore: activity,
  });
  return { app, cases, stateStore, stateLock, activity, incidentTypeStore };
}

type Method = "post" | "put";
const ROUTES: Array<[Method, string, Record<string, unknown>]> = [
  ["post", "/incident-type", { typeId: "ransomware" }],
  ["put", "/narrative", { narrativeTimeline: "edited narrative" }],
  ["put", "/attack-path", { attackerPath: "edited path" }],
  ["post", "/analyst-edits/narrative/accept-ai", { aiVersion: "ai text" }],
  ["put", "/questions/q1/answer", { answer: "phishing" }],
  ["post", "/questions/q1/keep-mine", { aiStatus: "answered", aiAnswer: "ai answer" }],
  ["post", "/hunt/convert-to-incident", {}],
  ["post", "/events", { timestamp: T, description: "manual event after close", severity: "High" }],
  ["post", "/questions", { question: "Was anything exfiltrated?" }],
  ["post", "/simulation-override", { treatAsReal: true }],
  ["post", "/findings/f1/severity-restore", { updatedBy: "Alice" }],
  ["post", "/intel-retirement/f2", { decision: "retire" }],
  ["post", "/ioc-overrides/merge", { from: "i1", into: "i2" }],
  ["post", "/hunt-query/finding-evidence", { dataset: "forensic", findingId: "f2", eventIds: ["e1"] }],
  ["post", "/iocs", { type: "ip", value: "198.51.100.4" }],
];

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

describe(
  "a locked analyst write re-checks the case after waiting for the lock (#3327)",
  { timeout: POLL_TIMEOUT_MS * 2 },
  () => {
    it.each(ROUTES)(
      "%s %s answers 423 and writes nothing when the case closed while it waited",
      async (method, path, body) => {
        const { app, cases, stateStore, stateLock, activity, incidentTypeStore } = await makeApp();
        const before = JSON.stringify(await stateStore.load("c1"));

        // Another writer (an import settle, a synthesis save) holds the case's state lock.
        let release!: () => void;
        const gate = new Promise<void>((resolve) => (release = resolve));
        const holder = stateLock.runExclusive("c1", () => gate);

        const queued = stateLock.nextQueued();
        const agent = request(app);
        const call = agent[method](`/cases/c1${path}`)
          .send(body)
          .then((r) => r);
        try {
          // Either the write queues behind the held lock, or it finishes without it.
          await withinBudget([queued, call], "the write to queue");
          // The case is closed from another tab while the write waits.
          await cases.setCaseStatus("c1", "closed");
        } finally {
          release();
        }
        const [res] = await Promise.all([call, holder]);

        expect(res.status, JSON.stringify(res.body)).toBe(423);
        expect(String(res.body.error)).toContain("closed");
        expect(JSON.stringify(await stateStore.load("c1"))).toBe(before);
        expect((await incidentTypeStore.loadRecord("c1")).typeId).toBeFalsy();
        await new Promise((r) => setTimeout(r, 20)); // let a fire-and-forget activity append land
        expect(await activity.load("c1")).toEqual([]);
      },
    );

    it("POST /hunt-query/finding-evidence is refused on a case that is already closed", async () => {
      const { app, cases, stateStore } = await makeApp();
      const before = JSON.stringify(await stateStore.load("c1"));
      await cases.setCaseStatus("c1", "closed");
      const res = await request(app)
        .post("/cases/c1/hunt-query/finding-evidence")
        .send({ dataset: "forensic", findingId: "f2", eventIds: ["e1"] });
      expect(res.status).toBe(423);
      expect(JSON.stringify(await stateStore.load("c1"))).toBe(before);
    });
  },
);
