import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import sharp from "sharp";
import {
  applyCliAiOverrides,
  buildCliAiRuntime,
  buildCliPipeline,
  describeDestination,
} from "../../src/composition/cliAiRuntime.js";
import { TesseractOcrRunner, OcrRedactionError, type OcrRunner } from "../../src/analysis/ocrRedact.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";
import type { CaptureMetadata } from "../../src/types.js";

// #3114: `npm run reanalyze` must resolve providers and gate screenshots exactly like the server.

const LOCAL_OLLAMA = "http://localhost:11434/v1";

describe("applyCliAiOverrides", () => {
  it("returns a new env and never mutates the input", () => {
    const env = { DFIR_VISION_PROVIDER: "openai" };
    const out = applyCliAiOverrides(env, { provider: "ollama", model: "llava", baseUrl: LOCAL_OLLAMA });
    expect(env).toEqual({ DFIR_VISION_PROVIDER: "openai" });
    expect(out.DFIR_VISION_PROVIDER).toBe("ollama");
    expect(out.DFIR_VISION_MODEL).toBe("llava");
    expect(out.DFIR_VISION_BASE_URL).toBe(LOCAL_OLLAMA);
  });

  it("maps the synthesis flags onto the server's DFIR_AI_SYNTH_* names and skips blanks", () => {
    const out = applyCliAiOverrides(
      { DFIR_AI_SYNTH_MODEL: "kept" },
      { synthProvider: "openrouter", synthModel: "  ", synthKey: "k", synthBaseUrl: undefined },
    );
    expect(out.DFIR_AI_SYNTH_PROVIDER).toBe("openrouter");
    expect(out.DFIR_AI_SYNTH_MODEL).toBe("kept");
    expect(out.DFIR_AI_SYNTH_KEY).toBe("k");
    expect(out.DFIR_AI_SYNTH_BASE_URL).toBeUndefined();
  });
});

describe("buildCliAiRuntime — provider resolution and the OCR gate", () => {
  it("reads the per-provider base URL, treats the local daemon as local and skips OCR", () => {
    const rt = buildCliAiRuntime({
      DFIR_VISION_PROVIDER: "ollama",
      DFIR_VISION_MODEL: "llava",
      DFIR_AI_BASE_URL_OLLAMA: LOCAL_OLLAMA,
    });
    expect(rt.provider?.name).toBe("ollama");
    expect(rt.vision.baseUrl).toBe(LOCAL_OLLAMA);
    expect(rt.visionIsLocal).toBe(true);
    expect(rt.ocrRunner).toBeUndefined();
  });

  it("gives ollama with no base URL (hosted Ollama Cloud) the Tesseract OCR runner", () => {
    const rt = buildCliAiRuntime({ DFIR_VISION_PROVIDER: "ollama", DFIR_VISION_MODEL: "llava" });
    expect(rt.visionIsLocal).toBe(false);
    expect(rt.ocrRunner).toBeInstanceOf(TesseractOcrRunner);
  });

  it("treats a cloud-tagged ollama model behind a loopback URL as external", () => {
    const rt = buildCliAiRuntime({
      DFIR_VISION_PROVIDER: "ollama",
      DFIR_VISION_MODEL: "gpt-oss:120b-cloud",
      DFIR_AI_BASE_URL_OLLAMA: LOCAL_OLLAMA,
    });
    expect(rt.visionIsLocal).toBe(false);
    expect(rt.ocrRunner).toBeInstanceOf(TesseractOcrRunner);
  });

  // #3124: the LiteLLM base URL is the proxy's address, not the model's.
  it("gives litellm on a loopback proxy the OCR runner unless the vision model is listed as local", () => {
    const env = {
      DFIR_VISION_PROVIDER: "litellm",
      DFIR_VISION_MODEL: "llava",
      DFIR_AI_BASE_URL_LITELLM: "http://localhost:4000/v1",
    };
    const unlisted = buildCliAiRuntime(env);
    expect(unlisted.visionIsLocal).toBe(false);
    expect(unlisted.ocrRunner).toBeInstanceOf(TesseractOcrRunner);
    const listed = buildCliAiRuntime({ ...env, DFIR_AI_LITELLM_LOCAL_MODELS: "llava" });
    expect(listed.visionIsLocal).toBe(true);
    expect(listed.ocrRunner).toBeUndefined();
  });

  it("treats claude-code with a stale loopback URL as external", () => {
    const rt = buildCliAiRuntime({
      DFIR_VISION_PROVIDER: "claude-code",
      DFIR_VISION_BASE_URL: LOCAL_OLLAMA,
    });
    expect(rt.visionIsLocal).toBe(false);
    expect(rt.ocrRunner).toBeInstanceOf(TesseractOcrRunner);
  });

  it("decides OCR from the CLI-overridden endpoint, not the saved one", () => {
    const saved = { DFIR_VISION_PROVIDER: "ollama", DFIR_AI_BASE_URL_OLLAMA: LOCAL_OLLAMA };
    const rt = buildCliAiRuntime(applyCliAiOverrides(saved, { provider: "openrouter", model: "x/y" }));
    expect(rt.provider?.name).toBe("openrouter");
    expect(rt.visionIsLocal).toBe(false);
    expect(rt.ocrRunner).toBeInstanceOf(TesseractOcrRunner);
  });

  it("builds synthesis from its own per-provider settings, like the server", () => {
    const rt = buildCliAiRuntime({
      DFIR_VISION_PROVIDER: "ollama",
      DFIR_VISION_MODEL: "llava",
      DFIR_AI_BASE_URL_OLLAMA: LOCAL_OLLAMA,
      DFIR_AI_SYNTH_PROVIDER: "openrouter",
      DFIR_AI_SYNTH_MODEL: "x/strong",
      DFIR_AI_BASE_URL_OPENROUTER: "https://openrouter.example/api/v1",
    });
    expect(rt.synthesisProvider?.name).toBe("openrouter");
    expect(rt.synthesis.baseUrl).toBe("https://openrouter.example/api/v1");
    expect(rt.twoTier).toBe(true);
    expect(rt.visionIsLocal).toBe(true);
  });

  it("describes each role's destination without printing a full URL", () => {
    expect(describeDestination({ provider: "ollama", model: "m", baseUrl: `${LOCAL_OLLAMA}` })).toBe(
      "http://localhost:11434",
    );
    expect(describeDestination({ provider: "ollama", model: "m", baseUrl: "" })).toBe(
      "provider default endpoint",
    );
    expect(describeDestination({ provider: "ollama", model: "m", baseUrl: "not a url" })).toBe(
      "invalid base URL",
    );
  });

  it("returns no provider when none is configured", () => {
    expect(buildCliAiRuntime({}).provider).toBeUndefined();
  });
});

// ── The CLI pipeline wiring actually applies the runner before the provider sees the image ──

class CapturingProvider implements AIProvider {
  readonly name = "capture";
  readonly model = "mock-model";
  calls: AnalyzeRequest[] = [];
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.calls.push(req);
    return {
      rawText: JSON.stringify({
        findings: [],
        iocs: [],
        mitreTechniques: [],
        threadsOpened: [],
        threadsClosed: [],
        forensicEvents: [],
        timelineNote: "",
        summary: "",
      }),
    };
  }
}

function capture(seq: number): CaptureMetadata {
  return {
    caseId: "c1",
    sequenceNumber: seq,
    timestamp: `2026-05-28T10:0${seq}:00.000Z`,
    url: "https://velociraptor.example",
    tabTitle: "VR",
    triggerType: "timer",
    contentHash: "0000000000000000",
    isDuplicate: false,
    screenshotFile: `00000${seq}_t.webp`,
  };
}

async function setup(runner: OcrRunner, opts: { reset?: boolean } = {}) {
  const root = await mkdtemp(join(tmpdir(), "dfir-cliai-"));
  const store = new CaseStore(root);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(store);
  const s = emptyState("c1");
  s.forensicTimeline = [
    {
      id: "e1",
      timestamp: "2026-01-01T00:00:00Z",
      description: "process run on TESTHOST01",
      severity: "High",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
      asset: "TESTHOST01",
    },
  ];
  await stateStore.save(s);
  // --reset: the CLI empties the state but hands the pre-reset state to the pipeline.
  const priorState = opts.reset ? await stateStore.load("c1") : undefined;
  if (opts.reset) await stateStore.save(emptyState("c1"));
  const original = (
    await sharp({ create: { width: 200, height: 60, channels: 3, background: { r: 255, g: 255, b: 255 } } })
      .png()
      .toBuffer()
  ).toString("base64");
  const provider = new CapturingProvider();
  // External endpoint → the runtime installs the (injected) OCR runner.
  const rt = buildCliAiRuntime(
    { DFIR_VISION_PROVIDER: "openrouter", DFIR_VISION_MODEL: "x/y" },
    { ocrRunnerFactory: () => runner },
  );
  expect(rt.ocrRunner).toBe(runner);
  const pipeline = buildCliPipeline({
    store,
    stateStore,
    runtime: { ...rt, provider, synthesisProvider: provider },
    imageLoader: async () => ({ base64: original, mimeType: "image/png" }),
    priorState,
  });
  return { pipeline, provider, original };
}

describe("buildCliPipeline — screenshot protection", () => {
  it("sends the OCR-redacted copy, not the original screenshot", async () => {
    const runner: OcrRunner = {
      recognize: async () => [{ text: "TESTHOST01", bbox: { x: 10, y: 10, w: 120, h: 24 }, confidence: 92 }],
    };
    const { pipeline, provider, original } = await setup(runner);
    await pipeline.analyzeWindow("c1", [capture(1)]);
    expect(provider.calls).toHaveLength(1);
    expect(provider.calls[0].images[0].base64).not.toBe(original);
  });

  it("after --reset, still redacts a host only the pre-reset timeline knew", async () => {
    const runner: OcrRunner = {
      recognize: async () => [{ text: "TESTHOST01", bbox: { x: 10, y: 10, w: 120, h: 24 }, confidence: 92 }],
    };
    const { pipeline, provider, original } = await setup(runner, { reset: true });
    await pipeline.analyzeWindow("c1", [capture(1)]);
    expect(provider.calls).toHaveLength(1);
    expect(provider.calls[0].images[0].base64).not.toBe(original);
  });

  it("sends nothing when OCR fails on any screenshot in the window", async () => {
    let n = 0;
    const runner: OcrRunner = {
      recognize: async () => {
        n += 1;
        if (n === 2) throw new Error("tesseract worker crashed");
        return [];
      },
    };
    const { pipeline, provider } = await setup(runner);
    await expect(pipeline.analyzeWindow("c1", [capture(1), capture(2)])).rejects.toBeInstanceOf(
      OcrRedactionError,
    );
    expect(provider.calls).toHaveLength(0);
  });
});
