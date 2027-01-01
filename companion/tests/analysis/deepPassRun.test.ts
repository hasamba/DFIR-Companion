import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import type { DeepPassCheckpoint } from "../../src/analysis/deepPass.js";
import { promptDescription } from "../../src/analysis/ai/promptDescription.js";
import { renderDeepPassLine } from "../../src/analysis/ai/eventLine.js";
import { fenceEvidence } from "../../src/analysis/ai/evidenceRule.js";
import { shownTokens } from "../../src/analysis/promptBudget.js";
import { renderStructuredTags } from "../../src/analysis/synthEvidence.js";
import { renderFoldSuffix } from "../../src/analysis/synthGroup.js";
import { byEventTime } from "../../src/analysis/forensicSort.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";
import {
  ProviderError,
  type AIProvider,
  type AnalyzeRequest,
  type AnalyzeResult,
} from "../../src/providers/provider.js";
import { PresidioApprovalRequired, type PresidioClient } from "../../src/analysis/presidio.js";
import { AnonControlStore } from "../../src/analysis/anonControl.js";

// Observation calls carry the OBSERVE system prompt ("ONE SLICE"); the final call carries the
// synthesis prompt. Splitting on that marker is the same trick tests/server/secondOpinion.test.ts
// uses to tell the synthesis and reconcile passes apart.
class ScriptedProvider implements AIProvider {
  readonly name = "scripted";
  readonly model = "mock-model";
  readonly observeRequests: AnalyzeRequest[] = [];
  readonly synthRequests: AnalyzeRequest[] = [];
  onCall?: () => void;
  constructor(
    private readonly observations: string,
    private readonly synth: string,
  ) {}
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    const isObserve = /ONE SLICE/i.test(req.systemPrompt);
    if (isObserve) this.observeRequests.push(req);
    else this.synthRequests.push(req);
    this.onCall?.();
    return { rawText: isObserve ? this.observations : this.synth };
  }
}

const SYNTH_DELTA = JSON.stringify({
  findings: [],
  iocs: [],
  mitreTechniques: [],
  attackerPath: "",
  summary: "done",
  forensicEvents: [],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "deep pass",
});

const OBSERVATIONS = JSON.stringify({
  observations: [
    { summary: "archive staged", hosts: ["ws-01"], eventIds: ["e0"], whyItMatters: "precedes an upload" },
  ],
});

let caseStore: CaseStore;
let stateStore: StateStore;

// Distinct rule TITLES, not numbered ones. patternKey normalizes bare numbers to <n> (so that
// "robocopy C:\data\1" and "…\2" fingerprint alike), which means "detection number 1" and
// "detection number 2" are ONE pattern and would collapse into a single grouped row — silently
// turning a 250-event fixture into 1 batch. Letters keep every row genuinely distinct.
function ruleTitle(i: number): string {
  const a = "abcdefghijklmnopqrstuvwxyz";
  return `${a[Math.floor(i / 26) % 26]}${a[i % 26]}`;
}

function seedEvents(n: number): ForensicEvent[] {
  return Array.from({ length: n }, (_, i) => ({
    id: `e${i}`,
    timestamp: `2026-05-20T${String(Math.floor(i / 60) % 24).padStart(2, "0")}:${String(i % 60).padStart(2, "0")}:00Z`,
    description: `distinct detection ${ruleTitle(i)}`,
    severity: "High" as const,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  }));
}

async function seed(events: ForensicEvent[]): Promise<InvestigationState> {
  const state: InvestigationState = { ...emptyState("c1"), forensicTimeline: events };
  await stateStore.save(state);
  return state;
}

// retries/backoffMs default to 3 × 500ms exponential in production; a test that deliberately fails a
// batch would then spend seconds sleeping, so failure paths pass a trivial schedule instead.
function makePipeline(
  provider: AIProvider,
  opts: { retries?: number; backoffMs?: number } = {},
): AnalysisPipeline {
  return new AnalysisPipeline({
    provider,
    stateStore,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    ...opts,
  });
}

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-deeppass-"));
  caseStore = new CaseStore(root);
  await caseStore.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  stateStore = new StateStore(caseStore);
  process.env.DFIR_AI_SYNTH_MAX_EVENTS = "100";
});

describe("deepPass", () => {
  it("makes one observation call per batch, then exactly one synthesis call", async () => {
    await seed(seedEvents(250));
    const provider = new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA);
    const result = await makePipeline(provider).deepPass("c1", { minSeverity: "High" });

    expect(provider.observeRequests).toHaveLength(3); // ceil(250 / 100)
    expect(provider.synthRequests).toHaveLength(1);
    expect(result.batches).toBe(3);
    expect(result.aborted).toBe(false);
  });

  it("says how many records a folded row holds and the last time (#4149)", async () => {
    const [row] = seedEvents(1);
    await seed([{ ...row, count: 30, endTimestamp: "2026-05-20T05:48:00Z" }]);
    const provider = new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA);
    await makePipeline(provider).deepPass("c1", { minSeverity: "High" });
    expect(provider.observeRequests[0].userPrompt).toContain("⟨30 times, last at 2026-05-20T05:48:00Z⟩");
  });

  // #4423: synthesis and Watson name what a grouped row stands for; the deep pass said "6 times" on one host.
  it("names the hosts of a grouped row, and each member's own command", async () => {
    const hosts = ["ACME-WS01", "ACME-WS02", "ACME-WS03", "ACME-WS04", "ACME-WS05", "ACME-WS06"];
    const row = (i: number, over: Partial<ForensicEvent>): ForensicEvent => ({
      ...seedEvents(1)[0],
      id: `g${i}`,
      timestamp: `2026-05-20T10:00:${String(i).padStart(2, "0")}Z`,
      ...over,
    });
    await seed(hosts.map((asset, i) => row(i, { asset, description: "Suspicious service installed" })));
    const provider = new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA);
    await makePipeline(provider).deepPass("c1", { minSeverity: "High" });
    const prompt = provider.observeRequests[0].userPrompt;
    expect(prompt).toContain(
      "⟨grouped: 6× identical detection on 6 hosts (ACME-WS01, ACME-WS02, ACME-WS03, ACME-WS04, +2 more)",
    );

    const commands = ["/c whoami /all", "/c net view", "/c ipconfig /all", "/c systeminfo"];
    await seed(
      commands.map((args, i) =>
        row(i, {
          asset: "ACME-WS01",
          description: "Discovery command",
          processName: "cmd.exe",
          commandLine: `cmd.exe ${args}`,
        }),
      ),
    );
    const second = new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA);
    await makePipeline(second).deepPass("c1", { minSeverity: "High" });
    for (const command of commands) expect(second.observeRequests[0].userPrompt).toContain(command);
  });

  // #4422: the batch text is pinned byte for byte, written out here and not through the renderer.
  it("sends each row as id, time, severity, description, tags and fold count (#4422)", async () => {
    const rows = seedEvents(5);
    await seed([
      { ...rows[0], description: "first  line\nsecond line" },
      { ...rows[1], timestamp: "" },
      { ...rows[2], description: `${"staging folder note ".repeat(30)}[lab-setup: demo reason]` },
      { ...rows[3], count: 30, endTimestamp: "2026-05-20T05:48:00Z" },
      {
        ...rows[4],
        description: `Demo copy ${"staging".repeat(60)}`,
        commandLine: `cmd.exe /c copy ${"staging".repeat(60)}.docx \\\\ACME-FS01\\share`,
        processName: "cmd.exe",
        asset: "ACME-WS01",
        dstIp: "192.0.2.20",
        port: 445,
      },
    ]);
    const stored = (await stateStore.load("c1")).forensicTimeline;
    const expected = [...stored]
      .sort(byEventTime)
      .map(
        (e) =>
          `[${e.id}] ${e.timestamp || "(undated)"} [${e.severity}] ${promptDescription(e.description)}${renderStructuredTags(e)}${renderFoldSuffix(e)}`,
      )
      .join("\n");
    const provider = new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA);
    await makePipeline(provider).deepPass("c1", { minSeverity: "High" });

    // The preview measures with this function.
    expect(
      [...stored]
        .sort(byEventTime)
        .map((e) => renderDeepPassLine(e))
        .join("\n"),
    ).toBe(expected);
    expect(provider.observeRequests[0].userPrompt).toBe(fenceEvidence("timeline", expected));
    expect(expected).toContain("first  line\nsecond line");
    expect(expected).toContain("(undated)");
    expect(expected).toContain("[lab-setup: demo reason]");
    expect(expected).toContain("⟨30 times");
    expect(expected).toContain("<net:");
  });

  // #4422: the preview's figure against what the run really sends, system prompt included.
  it("previews about the input tokens the batches send (#4422)", async () => {
    await seed(seedEvents(150));
    const provider = new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA);
    const pipeline = makePipeline(provider);
    const preview = await pipeline.deepPassPreview("c1");
    await pipeline.deepPass("c1", { minSeverity: "High" });

    const sent = provider.observeRequests.reduce(
      (sum, r) => sum + shownTokens(r.systemPrompt) + shownTokens(r.userPrompt),
      0,
    );
    const estimate = preview.floors.find((f) => f.floor === "High")!.estimatedInputTokens;
    expect(provider.observeRequests).toHaveLength(2);
    // Per-row rounding and the joining newlines are the only difference.
    expect(Math.abs(estimate - sent) / sent).toBeLessThan(0.01);
  });

  it("refuses before spending anything when the batch count exceeds the ceiling", async () => {
    await seed(seedEvents(250));
    const provider = new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA);

    await expect(
      makePipeline(provider).deepPass("c1", { minSeverity: "High", maxBatches: 2 }),
    ).rejects.toThrow(/3 batches/);
    expect(provider.observeRequests).toHaveLength(0); // nothing spent
    expect(provider.synthRequests).toHaveLength(0);
  });

  it("stops between batches when the abort signal fires and never synthesizes", async () => {
    await seed(seedEvents(250));
    const controller = new AbortController();
    const provider = new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA);
    provider.onCall = () => controller.abort(); // abort once the first batch has been served

    const result = await makePipeline(provider).deepPass("c1", {
      minSeverity: "High",
      signal: controller.signal,
    });

    expect(result.aborted).toBe(true);
    expect(provider.synthRequests).toHaveLength(0); // no final call, so nothing persisted
  });

  it("drops observations citing unknown event ids before the final synthesis", async () => {
    await seed(seedEvents(50));
    const ghost = JSON.stringify({
      observations: [{ summary: "ghost claim", eventIds: ["nope-9999"], whyItMatters: "x" }],
    });
    const provider = new ScriptedProvider(ghost, SYNTH_DELTA);

    const result = await makePipeline(provider).deepPass("c1", { minSeverity: "High" });

    expect(result.observations).toBe(0);
    expect(provider.synthRequests[0].userPrompt).not.toContain("ghost claim");
  });

  it("passes surviving observations into the final synthesis prompt", async () => {
    await seed(seedEvents(50));
    const provider = new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA);

    await makePipeline(provider).deepPass("c1", { minSeverity: "High" });

    expect(provider.synthRequests[0].userPrompt).toContain("DEEP-PASS OBSERVATIONS");
    expect(provider.synthRequests[0].userPrompt).toContain("archive staged");
  });

  it("reports progress for every batch", async () => {
    await seed(seedEvents(250));
    const seen: string[] = [];
    await makePipeline(new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA)).deepPass("c1", {
      minSeverity: "High",
      onProgress: (_d, _t, detail) => seen.push(detail),
    });

    expect(seen.filter((s) => /batch/i.test(s))).toHaveLength(3);
    expect(seen.some((s) => /synthesiz/i.test(s))).toBe(true);
  });

  it("resumes after the last durable observation checkpoint without re-reading completed batches", async () => {
    await seed(seedEvents(250));
    const firstProvider = new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA);
    const controller = new AbortController();
    let checkpoint: DeepPassCheckpoint | undefined;
    firstProvider.onCall = () => {
      if (firstProvider.observeRequests.length === 1) controller.abort();
    };

    await makePipeline(firstProvider).deepPass("c1", {
      minSeverity: "High",
      signal: controller.signal,
      onCheckpoint: async (saved) => {
        checkpoint = saved;
      },
    });
    expect(checkpoint?.nextBatch).toBe(1);

    const resumedProvider = new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA);
    const result = await makePipeline(resumedProvider).deepPass("c1", {
      minSeverity: "High",
      resumeFrom: checkpoint,
    });

    expect(resumedProvider.observeRequests).toHaveLength(2);
    expect(resumedProvider.synthRequests).toHaveLength(1);
    expect(result.observations).toBeGreaterThan(0);
  });

  it("returns a run summary the route can serialise", async () => {
    await seed(seedEvents(250));
    const result = await makePipeline(new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA)).deepPass("c1", {
      minSeverity: "High",
    });

    expect(result.floor).toBe("High");
    expect(result.events).toBe(250);
    expect(result.rows).toBe(250); // distinct descriptions → nothing groups
    expect(result.batches).toBe(3);
    expect(result.observations).toBeGreaterThan(0);
  });
});

describe("deepPass resilience", () => {
  // A live halcyon run died on batch 1 of 5 with "Bad control character in string literal in JSON":
  // one malformed model response destroyed a 20-minute, 5-call run. Observations are ADDITIVE, so a
  // bad batch must cost that batch's coverage and nothing more.
  class FlakyProvider implements AIProvider {
    readonly name = "flaky";
    readonly model = "mock-model";
    observeCalls = 0;
    synthCalls = 0;
    // Fails the FIRST batch on every attempt it gets, then behaves. `failAttempts` must equal that
    // batch's attempt budget (retries + 1) — size it larger and the later batches get eaten too,
    // which is what made this fixture wrongly report zero observations.
    constructor(private readonly failAttempts: number) {}
    async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
      if (/ONE SLICE/i.test(req.systemPrompt)) {
        this.observeCalls++;
        if (this.observeCalls <= this.failAttempts) {
          // Prose with no JSON at all. The original fixture here was a control-char-plus-truncation
          // response — parseJsonLoose now RECOVERS that shape (escape the control chars, close the
          // open structure), which is the point of those repairs, so it no longer exercises the
          // "batch failed" path. A refusal/prose reply has nothing to recover and still does.
          return { rawText: "I'm unable to analyse this slice." };
        }
        return { rawText: OBSERVATIONS };
      }
      this.synthCalls++;
      return { rawText: SYNTH_DELTA };
    }
  }

  it("skips a batch whose response never parses and still completes the run", async () => {
    await seed(seedEvents(250)); // 3 batches at cap 100
    const provider = new FlakyProvider(2); // first batch is unrecoverable

    const result = await makePipeline(provider, { retries: 1, backoffMs: 1 }).deepPass("c1", {
      minSeverity: "High",
    });

    expect(result.aborted).toBe(false);
    expect(result.batchesFailed).toBeGreaterThan(0);
    expect(provider.synthCalls).toBe(1); // the final synthesis still ran
  });

  it("still collects observations from the batches that did parse", async () => {
    await seed(seedEvents(250));
    const result = await makePipeline(new FlakyProvider(2), { retries: 1, backoffMs: 1 }).deepPass("c1", {
      minSeverity: "High",
    });

    expect(result.observations).toBeGreaterThan(0); // batches 2 and 3 contributed
  });

  it("reports zero failures on a clean run", async () => {
    await seed(seedEvents(250));
    const result = await makePipeline(new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA)).deepPass("c1", {
      minSeverity: "High",
    });

    expect(result.batchesFailed).toBe(0);
  });
});

describe("deepPass + Presidio approval gate", () => {
  // Regression coverage for the carry-forward from Task 7: the per-batch catch in the deep-pass
  // observe loop (and its condense-round twin) is a generic "this batch didn't parse, keep going"
  // handler — see "skips a batch whose response never parses" above. PresidioApprovalRequired is
  // NOT a parse failure, it's the analyst-approval gate, and swallowing it into batchesFailed would
  // hand back a degraded-coverage result instead of the 409 the route layer needs to show the
  // approval panel.
  //
  // IMPORTANT: deepPass's FINAL step is itself a forced synthesize() call, which also runs through
  // analyzeRestored/presidioGate. A Presidio stub that flags EVERY call would still make the whole
  // run reject even with the old (broken) per-batch catch — via that final synthesis call, not via
  // the fix under test — which would pass for the wrong reason. So each test below fires the gate on
  // exactly ONE specific call (tracked by a counter) and returns NO findings on every other call, so
  // the ONLY way the run can end in rejection is the per-batch catch actually propagating it.
  function makeGatedPipeline(provider: AIProvider, client: PresidioClient): AnalysisPipeline {
    return new AnalysisPipeline({
      provider,
      stateStore,
      // Presidio only ever runs when anonymization itself is on — analyzeRestored short-circuits
      // (skipping the mask + presidioGate call entirely) when anonStore is unwired, since a missing
      // control resolves to disabled (see toAnonPolicy(null) in anonControl.ts). Without this, the
      // gate would never fire and these tests would pass VACUOUSLY regardless of the fix under test.
      anonStore: new AnonControlStore(caseStore),
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
      presidio: { client, url: "http://localhost:5002", minScore: 0.6 },
    });
  }

  // A Presidio client that flags a new PII value on exactly the given 1-based call number and is
  // silent (no findings) on every other call — including the final forced-synthesis call.
  function gateOnCall(callNumber: number): { client: PresidioClient; calls: () => number } {
    let calls = 0;
    return {
      calls: () => calls,
      client: {
        analyze: async () => {
          calls++;
          return calls === callNumber ? [{ entityType: "PERSON", value: "Jane Doe", score: 0.9 }] : [];
        },
      },
    };
  }

  it("propagates from the FIRST observe batch instead of looping through the rest", async () => {
    await seed(seedEvents(250)); // 3 batches at cap 100
    const provider = new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA);
    const { client, calls } = gateOnCall(1); // flags only the very first analyzeRestored call
    const pipeline = makeGatedPipeline(provider, client);

    await expect(pipeline.deepPass("c1", { minSeverity: "High" })).rejects.toBeInstanceOf(
      PresidioApprovalRequired,
    );
    // Without the fix, batch 1's catch swallows the error (batchesFailed++) and the loop continues:
    // batches 2 and 3 would each call the (ungated) client and reach provider.analyze, and the run
    // would fall through to a real (degraded) final synthesis — client call 4, also ungated, so it
    // would RESOLVE. With the fix, the rethrow on batch 1 aborts the whole run immediately.
    expect(provider.observeRequests).toHaveLength(0);
    expect(provider.synthRequests).toHaveLength(0);
    expect(calls()).toBe(1); // proves the run stopped at the first call
  });

  it("propagates from a MIDDLE observe batch, not just a first-batch special case", async () => {
    await seed(seedEvents(250)); // 3 batches at cap 100
    const provider = new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA);
    const { client, calls } = gateOnCall(2); // flags only batch 2's call
    const pipeline = makeGatedPipeline(provider, client);

    await expect(pipeline.deepPass("c1", { minSeverity: "High" })).rejects.toBeInstanceOf(
      PresidioApprovalRequired,
    );
    // Batch 1 succeeded (ungated) and reached provider.analyze; batch 2 threw and — with the fix —
    // stopped the run before batch 3 or the final synthesis were ever attempted.
    expect(provider.observeRequests).toHaveLength(1);
    expect(provider.synthRequests).toHaveLength(0);
    expect(calls()).toBe(2);
  });

  it("propagates from the condense-round loop, not just the observe loop", async () => {
    // Force at least one condense round: budgetTokens <= 0 makes digestFitsBudget always false, so
    // planCondenseRounds always has work to do regardless of how few observations there are.
    process.env.DFIR_AI_CONTEXT_TOKENS = "1";
    try {
      await seed(seedEvents(10)); // 1 observe batch (cap far exceeds 10)
      const provider = new ScriptedProvider(OBSERVATIONS, SYNTH_DELTA);
      const { client, calls } = gateOnCall(2); // call 1 = observe (ungated); call 2 = condense
      const pipeline = makeGatedPipeline(provider, client);

      await expect(pipeline.deepPass("c1", { minSeverity: "High" })).rejects.toBeInstanceOf(
        PresidioApprovalRequired,
      );
      // The observe batch succeeded and reached provider.analyze; the condense round threw and — with
      // the fix — stopped the run before any further condense rounds or the final synthesis ran.
      expect(provider.observeRequests).toHaveLength(1);
      expect(provider.synthRequests).toHaveLength(0);
      expect(calls()).toBe(2);
    } finally {
      delete process.env.DFIR_AI_CONTEXT_TOKENS;
    }
  });
});

describe("deep pass: a provider's too-long refusal reaches the batch split (#4417)", () => {
  it("reads a refused batch as two halves through the real observer", async () => {
    await seed(seedEvents(40));
    const observed: number[] = [];
    const provider: AIProvider = {
      name: "scripted",
      model: "mock-model",
      analyze: async (req) => {
        if (!/ONE SLICE/i.test(req.systemPrompt)) return { rawText: SYNTH_DELTA };
        observed.push([...req.userPrompt.matchAll(/^\[e\d+\]/gm)].length);
        if (observed.length === 1) throw new ProviderError("prompt is too long", "context");
        return { rawText: OBSERVATIONS };
      },
    };
    const pipeline = new AnalysisPipeline({
      provider,
      stateStore,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
      backoffMs: 0,
    });
    const result = await pipeline.deepPass("c1", { minSeverity: "Low" });
    expect(observed).toEqual([40, 20, 20]);
    expect(result.batchesFailed).toBe(0);
  });
});
