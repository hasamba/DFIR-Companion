import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { SynthMetaStore, buildSynthesisCoverage } from "../../src/analysis/synthMeta.js";
import { awaitActivityEntry } from "../helpers/activityLog.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { emptyState, type ForensicEvent, type Severity } from "../../src/analysis/stateTypes.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";
import { POLL_TIMEOUT_MS, pollFor } from "../helpers/poll.js";
import { JobLedgerStore } from "../../src/analysis/jobLedgerStore.js";
import { JobManager } from "../../src/analysis/jobManager.js";
import { getServerLogger, setServerLogger } from "../../src/logging/serverLogger.js";
import { DEEP_PASS_CHECKPOINT_UNREADABLE } from "../../src/routes/deepPass.js";
import { enableCaseAi } from "../helpers/enableCaseAi.js";
import { HostDuplicateDismissalStore } from "../../src/analysis/hostDuplicateDismissals.js";

class ScriptedProvider implements AIProvider {
  readonly name = "scripted";
  readonly model = "mock-model";
  calls = 0;
  // When true, every batch (observation) call fails — the partial-coverage path under test.
  constructor(private readonly failBatches = false) {}
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.calls++;
    if (/ONE SLICE/i.test(req.systemPrompt)) {
      if (this.failBatches) throw new Error("Bad control character in string literal in JSON");
      return {
        rawText: JSON.stringify({ observations: [{ summary: "s", eventIds: ["c0"], whyItMatters: "w" }] }),
      };
    }
    return {
      rawText: JSON.stringify({
        findings: [],
        iocs: [],
        mitreTechniques: [],
        attackerPath: "",
        summary: "s",
        forensicEvents: [],
        threadsOpened: [],
        threadsClosed: [],
        timelineNote: "",
      }),
    };
  }
}

// Letters, not numbers: patternKey normalizes bare numbers to <n>, so numbered descriptions would all
// collapse into one grouped row and the counts under test would be meaningless.
function title(i: number): string {
  const a = "abcdefghijklmnopqrstuvwxyz";
  return `${a[Math.floor(i / 26) % 26]}${a[i % 26]}`;
}

function events(): ForensicEvent[] {
  const mk = (n: number, sev: Severity, p: string): ForensicEvent[] =>
    Array.from({ length: n }, (_, i) => ({
      id: `${p}${i}`,
      timestamp: `2026-05-20T${String(i % 24).padStart(2, "0")}:${String(i % 60).padStart(2, "0")}:00Z`,
      description: `${p} detection ${title(i)}`,
      severity: sev,
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
    }));
  return [
    ...mk(10, "Critical", "c"),
    ...mk(40, "High", "h"),
    ...mk(60, "Medium", "m"),
    ...mk(90, "Low", "l"),
    ...mk(20, "Info", "i"),
  ];
}

async function makeApp(opts: { aiConfigured?: boolean; failBatches?: boolean } = {}) {
  const root = await mkdtemp(join(tmpdir(), "dfir-deeppass-routes-"));
  const store = new CaseStore(root);
  const stateStore = new StateStore(store);
  const provider = new ScriptedProvider(opts.failBatches === true);
  // hasSynthesisProvider() is `synthesisProvider ?? provider`, so an "AI not configured" pipeline must
  // omit BOTH — leaving the vision provider in place would still satisfy the gate.
  const pipeline = buildRuntimePipeline({
    ...(opts.aiConfigured === false ? {} : { provider, synthesisProvider: provider }),
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  // Every AI-status broadcast the route makes, in order — the dashboard's "AI:" pill reads these.
  const aiStatus: { status: string; phase?: string; detail?: string }[] = [];
  const app = createApp(store, {
    pipeline,
    stateStore,
    aiConfigured: opts.aiConfigured !== false,
    activityLogStore: new ActivityLogStore(store),
    onAiStatus: (_caseId, evt) => {
      aiStatus.push(evt);
    },
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  await enableCaseAi(store, "c1");
  await stateStore.save({ ...emptyState("c1"), forensicTimeline: events() });
  return { app, stateStore, aiStatus, synthMeta: new SynthMetaStore(store) };
}

// #1457: what the last synthesis read, written the way pipeline.synthesize records it.
async function recordSynthesis(synthMeta: SynthMetaStore, considered: number, totalEvents = 220) {
  await synthMeta.record("c1", { added: [], removed: [], severityChanged: [] }, "2026-09-20T10:00:00Z", {
    durationMs: 1,
    eventCount: totalEvents,
    iocCount: 0,
    coverage: buildSynthesisCoverage({
      totalEvents,
      inWindow: totalEvents,
      scoped: totalEvents,
      considered,
      omittedHighSeverity: 0,
      promptTokensEstimate: 100,
      omittedInfo: 20,
    }),
  });
}

describe("deep-pass routes", () => {
  beforeEach(() => {
    process.env.DFIR_AI_SYNTH_MAX_EVENTS = "100";
    delete process.env.DFIR_DEEP_PASS_MAX_BATCHES;
  });

  it("GET .../deep-pass/preview returns one row per floor, most severe first", async () => {
    const { app } = await makeApp();

    const res = await request(app).get("/cases/c1/deep-pass/preview");

    expect(res.status).toBe(200);
    expect(res.body.floors.map((f: { floor: string }) => f.floor)).toEqual([
      "Critical",
      "High",
      "Medium",
      "Low",
    ]);
    for (const f of res.body.floors) {
      expect(f).toHaveProperty("events");
      expect(f).toHaveProperty("rows");
      expect(f).toHaveProperty("batches");
      expect(f).toHaveProperty("estimatedInputTokens");
    }
  });

  it("preview never counts Info events, which never reach a prompt", async () => {
    const { app } = await makeApp();

    const res = await request(app).get("/cases/c1/deep-pass/preview");

    const low = res.body.floors.find((f: { floor: string }) => f.floor === "Low");
    expect(low.events).toBe(200); // 10 + 40 + 60 + 90, the 20 Info excluded
  });

  it("preview says it does not know what synthesis read when none has run", async () => {
    const { app } = await makeApp();

    const res = await request(app).get("/cases/c1/deep-pass/preview");

    expect(res.body.synthesisRead).toEqual({ verdict: "unknown" });
  });

  it("preview says a deep pass has nothing new to read when synthesis read every graded event", async () => {
    const { app, synthMeta } = await makeApp();
    await recordSynthesis(synthMeta, 200); // 220 events, 20 Info never sent, the other 200 all read

    const res = await request(app).get("/cases/c1/deep-pass/preview");

    expect(res.body.synthesisRead).toEqual({
      verdict: "nothing-new",
      at: "2026-09-20T10:00:00Z",
      considered: 200,
    });
  });

  it("preview counts what a deep pass would recover when the size limit cut the synthesis prompt", async () => {
    const { app, synthMeta } = await makeApp();
    await recordSynthesis(synthMeta, 100);

    const res = await request(app).get("/cases/c1/deep-pass/preview");

    expect(res.body.synthesisRead).toEqual({ verdict: "gains", at: "2026-09-20T10:00:00Z", unread: 100 });
  });

  it("preview says the audit is stale when the timeline changed since that synthesis", async () => {
    const { app, synthMeta } = await makeApp();
    await recordSynthesis(synthMeta, 150, 150); // recorded against a 150-event timeline; the case now has 220

    const res = await request(app).get("/cases/c1/deep-pass/preview");

    expect(res.body.synthesisRead).toEqual({
      verdict: "stale",
      at: "2026-09-20T10:00:00Z",
      eventsThen: 150,
      eventsNow: 220,
    });
  });

  it("POST .../deep-pass rejects an unparseable minSeverity rather than defaulting", async () => {
    const { app } = await makeApp();

    const res = await request(app).post("/cases/c1/deep-pass").send({ minSeverity: "banana" });

    expect(res.status).toBe(400); // must NOT silently fall back to reading everything
  });

  it("POST .../deep-pass runs the pass and returns its summary", async () => {
    const { app } = await makeApp();

    const res = await request(app).post("/cases/c1/deep-pass").send({ minSeverity: "High" });

    expect(res.status).toBe(200);
    expect(res.body.floor).toBe("High");
    expect(res.body.batches).toBeGreaterThan(0);
    expect(res.body.aborted).toBe(false);
  });

  // The "AI:" pill is the only always-visible sign that the model is working. A deep pass is the
  // LONGEST AI run in the product — many minutes, sometimes tens of them — and it used to leave the
  // pill reading "ready (waiting for activity)" the whole time, which says the opposite of the truth.
  it("drives the AI-status pill while it runs, then puts it back to idle", async () => {
    const { app, aiStatus } = await makeApp();

    await request(app).post("/cases/c1/deep-pass").send({ minSeverity: "High" });

    expect(aiStatus.length).toBeGreaterThan(1);
    const first = aiStatus[0];
    expect(first.status).toBe("analyzing");
    expect(String(first.detail)).toMatch(/deep pass \(High\+\)/);
    // phase must mark this as genuine AI work: the client relabels un-phased "analyzing" events as a
    // deterministic import whenever the per-case live-analysis toggle is off (see applyAiStatus).
    expect(first.phase).toBe("deep-pass");
    // The run ends idle — a pill stuck on "analyzing" is as misleading as one stuck on "ready".
    expect(aiStatus[aiStatus.length - 1].status).toBe("idle");
  });

  it("names the batch it is on, so a long run visibly progresses", async () => {
    const { app, aiStatus } = await makeApp();

    await request(app).post("/cases/c1/deep-pass").send({ minSeverity: "Low" });

    const batchLines = aiStatus.filter((e) => /batch \d+ of \d+/i.test(String(e.detail)));
    expect(batchLines.length).toBeGreaterThan(0);
    expect(batchLines.every((e) => e.status === "analyzing" && e.phase === "deep-pass")).toBe(true);
  });

  it("leaves the pill idle — not stuck analyzing — when a run is refused", async () => {
    const { app, aiStatus } = await makeApp();
    process.env.DFIR_DEEP_PASS_MAX_BATCHES = "1";

    const res = await request(app).post("/cases/c1/deep-pass").send({ minSeverity: "Low" });

    expect(res.status).toBe(400);
    // Refusals are user-correctable, so the pill must not be left claiming an AI failure either.
    const last = aiStatus[aiStatus.length - 1];
    expect(last.status).toBe("idle");
  });

  it("refusing an over-ceiling run is a 400 that names the problem, not a 500", async () => {
    const { app } = await makeApp();
    process.env.DFIR_DEEP_PASS_MAX_BATCHES = "1";

    const res = await request(app).post("/cases/c1/deep-pass").send({ minSeverity: "Low" });

    expect(res.status).toBe(400);
    expect(String(res.body.error)).toMatch(/batches/i);
  });

  it("501s when no synthesis provider is configured", async () => {
    const { app } = await makeApp({ aiConfigured: false });

    const res = await request(app).post("/cases/c1/deep-pass").send({ minSeverity: "High" });

    expect(res.status).toBe(501);
  });

  // A deep pass ends in a forced synthesize() that REWRITES the case conclusions. /synthesize itself
  // refuses that on a closed or archived case (423); without the same guard here the dashboard's Run
  // button would be a way to spend many minutes and hundreds of thousands of tokens rewriting a case
  // the analyst has already signed off.
  it("423s on a closed case rather than re-writing its conclusions", async () => {
    const { app } = await makeApp();
    await request(app).patch("/cases/c1/status").send({ status: "closed" });

    const res = await request(app).post("/cases/c1/deep-pass").send({ minSeverity: "High" });

    expect(res.status).toBe(423);
    expect(String(res.body.error)).toMatch(/closed/i);
  });

  it("423s on an archived case", async () => {
    const { app } = await makeApp();
    await request(app).patch("/cases/c1/status").send({ status: "closed" });
    await request(app).post("/cases/c1/archive").send({ removeFromList: true });

    const res = await request(app).post("/cases/c1/deep-pass").send({ minSeverity: "High" });

    expect(res.status).toBe(423);
  });

  // A run whose batches failed read LESS than it appears to. The HTTP body is transient — the
  // activity log is the durable record an analyst re-reads days later, so partial coverage has to
  // survive there too, or an incomplete read is silently filed as a complete one.
  it(
    "records failed batches in the activity log, not just in the response body",
    async () => {
      const { app } = await makeApp({ failBatches: true });

      const res = await request(app).post("/cases/c1/deep-pass").send({ minSeverity: "High" });
      expect(res.status).toBe(200);
      expect(res.body.batchesFailed).toBeGreaterThan(0);

      const entry = await awaitActivityEntry(app, "c1", "deep-pass");
      expect(String(entry.detail)).toMatch(/fail/i);
    },
    POLL_TIMEOUT_MS * 2,
  ); // one poll budget, doubled to leave room for setup + assertions

  // The dashboard must be able to DISABLE the Run button up front instead of letting the analyst
  // click into a 501. /health.aiEnabled is the VISION gate (hasAiProvider) and answers the wrong
  // question here — deep pass runs on the synthesis provider.
  it("/health reports whether a SYNTHESIS provider is configured", async () => {
    const { app } = await makeApp();

    const res = await request(app).get("/health");

    expect(res.body.synthesisEnabled).toBe(true);
  });

  it("/health reports synthesisEnabled false with no provider", async () => {
    const { app } = await makeApp({ aiConfigured: false });

    const res = await request(app).get("/health");

    expect(res.body.synthesisEnabled).toBe(false);
  });

  it(
    "says nothing about failures when every batch succeeded",
    async () => {
      const { app } = await makeApp();

      await request(app).post("/cases/c1/deep-pass").send({ minSeverity: "High" });

      const entry = await awaitActivityEntry(app, "c1", "deep-pass");
      expect(String(entry.detail)).not.toMatch(/fail/i);
    },
    POLL_TIMEOUT_MS * 2,
  );
});

// #2495: a damaged saved checkpoint used to send zod's issue list to the Jobs panel as the job error,
// and left the AI pill at "analyzing — resuming deep pass". The analyst now gets one plain sentence,
// the issues go to the server log, and the pill ends at "error".
describe("resuming a deep pass from a damaged checkpoint (#2495)", () => {
  const previous = getServerLogger();
  afterEach(() => setServerLogger(previous));

  it(
    "fails the job with a plain sentence, logs the issues and ends the AI pill at error",
    async () => {
      const warns: string[] = [];
      setServerLogger({
        debug: () => undefined,
        info: () => undefined,
        warn: (msg: string) => void warns.push(msg),
        error: () => undefined,
        getLevel: () => "info",
        setLevel: () => undefined,
        close: async () => undefined,
      });
      const root = await mkdtemp(join(tmpdir(), "dfir-deeppass-resume-"));
      const store = new CaseStore(root);
      const stateStore = new StateStore(store);
      await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
      await enableCaseAi(store, "c1");
      await stateStore.save({ ...emptyState("c1"), forensicTimeline: events() });
      const ledger = new JobLedgerStore(store);
      const first = new JobManager({ ledger });
      await first.ready();
      const started = first.register({
        caseId: "c1",
        kind: "deep-pass",
        cancellable: true,
        resumable: true,
        maxRetries: 2,
        parameters: { minSeverity: "High" },
      });
      await started.ready;
      await first.checkpoint(started.jobId, {
        done: 1,
        total: 3,
        detail: "committed observation batch 1/3",
        cursor: {
          nextBatch: 1,
          totalBatches: 3,
          floor: "High",
          selectionHash: "x",
          observations: [],
          batchesFailed: 0,
        },
      });

      const restarted = new JobManager({ ledger });
      await restarted.ready();
      const provider = new ScriptedProvider();
      const aiStatus: { status: string; detail?: string }[] = [];
      const app = createApp(store, {
        pipeline: buildRuntimePipeline({
          provider,
          synthesisProvider: provider,
          stateStore,
          store,
          imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
        }),
        stateStore,
        aiConfigured: true,
        jobManager: restarted,
        onAiStatus: (_caseId, evt) => void aiStatus.push(evt),
      });

      const res = await request(app).post(`/api/jobs/${started.jobId}/resume`);
      expect(res.status).toBe(202);
      const failed = await pollFor("resumed deep pass failing", async () => {
        const job = restarted.get(started.jobId);
        return job?.status === "failed" ? job : undefined;
      });

      expect(failed.error).toBe(DEEP_PASS_CHECKPOINT_UNREADABLE);
      expect(failed.error).not.toMatch(/invalid_string|invalid_type|selectionHash/);
      expect(aiStatus.at(-1)).toMatchObject({ status: "error", detail: DEEP_PASS_CHECKPOINT_UNREADABLE });
      expect(warns.some((w) => w.includes(started.jobId) && w.includes("selectionHash"))).toBe(true);
    },
    POLL_TIMEOUT_MS * 2,
  );
});

// #4189: the duplicate-host hold used to be met only at the final synthesis, after every batch had
// been read and paid for.
describe("a deep pass on a case held for a duplicate host (#4189)", () => {
  async function heldApp() {
    const store = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-deeppass-held-")));
    await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
    await enableCaseAi(store, "c1");
    const stateStore = new StateStore(store);
    const timeline = events().map((e, i) => ({ ...e, asset: i % 2 ? "srv-01" : "srv-01.example.test" }));
    await stateStore.save({ ...emptyState("c1"), forensicTimeline: timeline });
    const provider = new ScriptedProvider();
    const jobManager = new JobManager({ ledger: new JobLedgerStore(store) });
    const aiStatus: { status: string; detail?: string }[] = [];
    const app = createApp(store, {
      pipeline: buildRuntimePipeline({
        provider,
        synthesisProvider: provider,
        stateStore,
        store,
        imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
      }),
      stateStore,
      aiConfigured: true,
      jobManager,
      onAiStatus: (_caseId, evt) => void aiStatus.push(evt),
    });
    return { app, provider, jobManager, aiStatus, dismissals: new HostDuplicateDismissalStore(store) };
  }

  beforeEach(() => {
    process.env.DFIR_AI_SYNTH_MAX_EVENTS = "100";
    delete process.env.DFIR_DEEP_PASS_MAX_BATCHES;
  });

  it("reads no batch, and reports the hold with the number of pairs", async () => {
    const h = await heldApp();
    const checkpoint = vi.spyOn(h.jobManager, "checkpoint");
    const res = await request(h.app).post("/cases/c1/deep-pass").send({ minSeverity: "Low" });
    expect(res.status).toBe(409);
    expect(res.body.error).toBe("host_merge_decision_required");
    expect(res.body.pairs).toHaveLength(1);
    expect(h.provider.calls).toBe(0);
    expect(h.aiStatus.at(-1)).toMatchObject({ status: "blocked" });
    expect(h.aiStatus.at(-1)?.detail).toContain("1 possible duplicate host awaiting a merge decision");
    const [job] = h.jobManager.list("c1").filter((j) => j.kind === "deep-pass");
    expect(job.failure?.code).toBe("held_for_analyst");
    expect(checkpoint).not.toHaveBeenCalled();
  });

  it("reads every batch once the analyst says they are two hosts", async () => {
    const h = await heldApp();
    await h.dismissals.append("c1", {
      canonical: "srv-01.example.test",
      other: "srv-01",
      dismissedAt: "2026-05-21T00:00:00Z",
      dismissedBy: "analyst",
    });
    const res = await request(h.app).post("/cases/c1/deep-pass").send({ minSeverity: "Low" });
    expect(res.status).toBe(200);
    expect(res.body.batches).toBeGreaterThan(1);
    expect(h.provider.calls).toBe(res.body.batches + 1);
  });
});
