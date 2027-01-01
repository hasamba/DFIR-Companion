import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SynthMetaStore, coverageLabel } from "../../src/analysis/synthMeta.js";
import { AnalysisRunStore } from "../../src/analysis/analysisRunStore.js";
import { AnonControlStore } from "../../src/analysis/anonControl.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { halvedRowBudget } from "../../src/analysis/promptBudget.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import {
  ProviderError,
  safetyStopError,
  type AIProvider,
  type AnalyzeRequest,
  type AnalyzeResult,
} from "../../src/providers/provider.js";

// #4417: a model that refuses the synthesis prompt as too long gets it once more at about half the
// size. A fake provider only; always a temp case root.

const ANSWER = JSON.stringify({ findings: [], summary: "done" });
const tooLong = () => new ProviderError("prompt is too long", "context");
const unrelated = () => new ProviderError("HTTP 400 bad field", "other");

const word = (i: number): string =>
  [i % 26, Math.floor(i / 26) % 26, 7].map((n) => String.fromCharCode(97 + n)).join("");

function ev(i: number): ForensicEvent {
  return {
    id: `e${i}`,
    timestamp: new Date(Date.UTC(2026, 3, 22, 10, 0, i)).toISOString(),
    description: `ACME-DC01 ran tool ${word(i)} for alice: ${"argument ".repeat(25)}`,
    severity: i % 10 === 0 ? "Critical" : "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: "ACME-DC01",
    sources: ["Sysmon"],
  };
}

const rowsIn = (prompt: string): number => [...prompt.matchAll(/^~?\s*\[e\d+\]/gm)].length;

// One scripted reply per send; the last one repeats.
function fake(name: string, replies: Array<Error | string | AnalyzeResult>, onCall?: () => void) {
  const sent: AnalyzeRequest[] = [];
  const provider: AIProvider = {
    name,
    model: name,
    analyze: async (req) => {
      sent.push(req);
      onCall?.();
      const r = replies[Math.min(sent.length - 1, replies.length - 1)];
      if (r instanceof Error) throw r;
      return typeof r === "string" ? { rawText: r } : r;
    },
  };
  return { provider, sent };
}

let cases: CaseStore;
let stateStore: StateStore;
let synthMetaStore: SynthMetaStore;
let analysisRunStore: AnalysisRunStore;

function pipeline(primary: AIProvider, extra: { fallback?: AIProvider; retries?: number } = {}) {
  return new AnalysisPipeline({
    stateStore,
    synthMetaStore,
    analysisRunStore,
    anonStore: new AnonControlStore(cases),
    synthesisProvider: primary,
    ...(extra.fallback
      ? { synthesisFallback: { provider: extra.fallback, label: "fallback" }, synthesisSafetyRetries: 0 }
      : {}),
    imageLoader: async () => ({ data: Buffer.from(""), mediaType: "image/png" }) as never,
    retries: extra.retries ?? 3,
    backoffMs: 0,
  });
}

beforeEach(async () => {
  process.env.DFIR_AI_CONTEXT_TOKENS = "60000";
  process.env.DFIR_AI_MAX_TOKENS = "2000";
  cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-shrink-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  synthMetaStore = new SynthMetaStore(cases);
  analysisRunStore = new AnalysisRunStore(cases, { appVersion: "test" });
  const s = emptyState("c1");
  for (let i = 0; i < 500; i++) s.forensicTimeline.push(ev(i));
  await stateStore.save(s);
});

afterEach(() => {
  delete process.env.DFIR_AI_CONTEXT_TOKENS;
  delete process.env.DFIR_AI_MAX_TOKENS;
});

describe("synthesis shrink on a too-long refusal (#4417)", () => {
  it("halves the refused prompt once, masks it, and records the rows left out", async () => {
    const { provider, sent } = fake("primary", [tooLong(), ANSWER]);
    await pipeline(provider).synthesize("c1");

    expect(sent).toHaveLength(2);
    const [first, second] = sent.map((r) => r.userPrompt);
    const ratio = second.length / first.length;
    expect(ratio).toBeGreaterThan(0.35);
    expect(ratio).toBeLessThan(0.65);
    for (const prompt of [first, second]) expect(prompt).not.toContain("ACME-DC01");

    const coverage = (await synthMetaStore.load("c1")).coverage!;
    expect(coverage.refusedRows).toBe(rowsIn(first) - rowsIn(second));
    expect(coverage.considered).toBe(rowsIn(second));
    expect(coverageLabel(coverage)).toContain("left out because the model refused the larger prompt");
    const run = (await analysisRunStore.list("c1")).find((r) => r.kind === "synthesis")!;
    expect(run.execution.warnings.join(" ")).toContain("refused the larger prompt");
  });

  it("fails after a second refusal, names the setting, and does not mark the inputs as done", async () => {
    const { provider, sent } = fake("primary", [tooLong()]);
    const p = pipeline(provider);
    await expect(p.synthesize("c1")).rejects.toThrow(/DFIR_AI_CONTEXT_TOKENS/);
    expect(sent).toHaveLength(2);
    expect((await synthMetaStore.load("c1")).coverage).toBeUndefined();
    await expect(p.synthesize("c1")).rejects.toThrow(); // not skipped as unchanged
    expect(sent).toHaveLength(4);
  });

  it("leaves an unrelated 400 as it was: same prompt, ordinary retries", async () => {
    const { provider, sent } = fake("primary", [unrelated()]);
    await expect(pipeline(provider, { retries: 2 }).synthesize("c1")).rejects.toThrow(/bad field/);
    expect(sent).toHaveLength(3);
    expect(new Set(sent.map((r) => rowsIn(r.userPrompt))).size).toBe(1);
  });

  it("sends nothing more when cancelled between the two sends", async () => {
    const stop = new AbortController();
    const { provider, sent } = fake("primary", [tooLong()], () => stop.abort());
    await expect(pipeline(provider).synthesize("c1", { signal: stop.signal })).rejects.toMatchObject({
      name: "AbortError",
    });
    expect(sent).toHaveLength(1);
  });

  it("retries a fallback model's refusal on the fallback, not on the stopped primary", async () => {
    const primary = fake("primary", [safetyStopError("primary")]);
    const fallback = fake("fallback", [tooLong(), ANSWER]);
    await pipeline(primary.provider, { fallback: fallback.provider }).synthesize("c1");
    expect(primary.sent).toHaveLength(1);
    expect(fallback.sent).toHaveLength(2);
    expect(rowsIn(fallback.sent[1].userPrompt)).toBeLessThan(rowsIn(fallback.sent[0].userPrompt));
  });

  it("stores the input count the provider reported, cache parts included", async () => {
    const usage = { inputTokens: 2, cacheCreationTokens: 150_000, cacheReadTokens: 11_000 };
    const { provider } = fake("primary", [{ rawText: ANSWER, usage }]);
    await pipeline(provider).synthesize("c1");
    const coverage = (await synthMetaStore.load("c1")).coverage!;
    expect(coverage.promptTokensReported).toBe(161_002);
    expect(coverage.refusedRows).toBeUndefined();
    expect(coverageLabel(coverage)).toContain("161k input tokens (provider's count)");
  });

  it("estimates the shown size at about 1.7 characters a token when none is reported", async () => {
    const { provider, sent } = fake("primary", [ANSWER]);
    await pipeline(provider).synthesize("c1");
    const coverage = (await synthMetaStore.load("c1")).coverage!;
    expect(coverage.promptTokensEstimate).toBeGreaterThan(sent[0].userPrompt.length / 2);
  });

  it("halves the whole prompt, and keeps a quarter of the rows when the fixed part is large", () => {
    expect(halvedRowBudget(20_000, 80_000)).toBe(30_000);
    expect(halvedRowBudget(70_000, 40_000)).toBe(10_000);
  });
});
