import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { HypothesisStore } from "../../src/analysis/hypothesisStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";
import { computeSynthHash, type SynthHashInput } from "../../src/analysis/ai/synthesisInputs.js";
import { renderEventLine, renderTaggedEventLine } from "../../src/analysis/ai/eventLine.js";
import { superRow } from "../../src/analysis/ai/watson/superTimelineSearch.js";
import { timelineRow } from "../../src/analysis/ai/watson/timelineLookup.js";
import { renderMemoryEvidence } from "../../src/analysis/memoryNextStep.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";

// #4150: every place that hands the AI a shortened row must show the row's stored outcome. All values
// are synthetic.

const MARK = "Example action by alice@example.com";
const TAG = "<outcome:failed>";

const row = (outcome = "failed", over: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id: "e1",
  timestamp: "2026-01-01T00:00:00Z",
  description: `${MARK} ${"a ".repeat(300)}[FAILED] ${"b ".repeat(300)}`,
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "WS-SYN-01",
  sources: ["Example"],
  canonical: createCanonicalEvent({
    event: { category: "process", type: "observation", outcome },
    time: { observed: "2026-01-01T00:00:00Z", normalized: "2026-01-01T00:00:00Z" },
    evidence: { rawRecords: [{ source: "test", locator: "record:0" }] },
    producer: { importer: "test", parserVersion: "1", mappingVersion: "test-v1" },
  }),
  ...over,
});

class CapturingProvider implements AIProvider {
  readonly name = "capture";
  readonly model = "mock-model";
  prompts: string[] = [];
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.prompts.push(req.userPrompt ?? "");
    return { rawText: "{}" };
  }
}

async function harness() {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-outcome-tag-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  const hypothesisStore = new HypothesisStore(cases);
  await hypothesisStore.add("c1", { title: "The account was used" });
  await superTimelineStore.append("c1", [row()]);
  await stateStore.save({ ...emptyState("c1"), forensicTimeline: [row()] });
  const provider = new CapturingProvider();
  const pipeline = new AnalysisPipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    superTimelineStore,
    hypothesisStore,
    imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
  });
  return { pipeline, provider };
}

const occurrences = (line: string): number => line.split(TAG).length - 1;

const TASK = {
  id: "t1",
  title: "Check the host",
  description: "Check WS-SYN-01",
  status: "open",
  priority: "high",
} as never;

const CALLS: ReadonlyArray<[string, (p: AnalysisPipeline) => Promise<unknown>]> = [
  ["synthesis", (p) => p.synthesize("c1")],
  ["the deep pass", (p) => p.deepPass("c1", { minSeverity: "Low" })],
  ["Explain", (p) => p.explainEvent("c1", "e1")],
  ["the view summary", (p) => p.viewSummary("c1", {})],
  ["the narrative", (p) => p.generateNarrative("c1")],
  ["the executive summary", (p) => p.executiveSummary("c1")],
  ["the hypothesis review", (p) => p.hypothesisReview("c1")],
  ["the fleet hunts", (p) => p.suggestHunts("c1")],
  ["the playbook hunts", (p) => p.suggestPlaybookHunts("c1", [TASK])],
  ["the hunts in another query language", (p) => p.caseHunts.suggest("c1", { language: "spl" })],
];

describe("the stored outcome reaches every reader of a shortened row (#4150)", () => {
  it.each(CALLS)("%s", async (_name, call) => {
    const { pipeline, provider } = await harness();
    await call(pipeline).catch(() => undefined);
    const lines = provider.prompts.flatMap((p) => p.split("\n")).filter((l) => l.includes(MARK));
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) expect(occurrences(line)).toBe(1);
  });

  it("the gap line, the referee line and Watson's rows, once each", () => {
    for (const line of [
      renderEventLine(row()),
      renderTaggedEventLine(row()),
      timelineRow(row()),
      superRow(row()),
    ])
      expect(occurrences(line)).toBe(1);
  });

  it("the memory evidence of the next-step call", () => {
    const text = renderMemoryEvidence([row("failed", { sources: ["Volatility"] })]);
    expect(occurrences(text)).toBe(1);
  });

  it("a corrected outcome on a long row makes synthesis run again", () => {
    const hash = (e: ForensicEvent): string => {
      const input: SynthHashInput = {
        scopedEvents: [e],
        iocs: [],
        scope: { mode: "all" } as never,
        markers: [],
        blocks: {} as never,
        observationsBlock: "",
      };
      return computeSynthHash(input);
    };
    expect(hash(row("success"))).not.toBe(hash(row("failed")));
  });
});
