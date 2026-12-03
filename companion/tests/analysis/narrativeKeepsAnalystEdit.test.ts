import { describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { editAnalystText } from "../../src/analysis/analystEdits.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";

// #3215: the Generate button never overwrites a narrative the analyst edited. Synthetic data only.

class Fixed implements AIProvider {
  readonly name = "fixed";
  readonly model = "fixed-1";
  constructor(private readonly text: string) {}
  async analyze(_req: AnalyzeRequest): Promise<AnalyzeResult> {
    return { rawText: JSON.stringify({ narrativeTimeline: this.text }) };
  }
}

async function setup(generated: string, edited: boolean) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-narr-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  const stateStore = new StateStore(cases);
  const st = { ...emptyState("c1"), narrativeTimeline: "AI story" };
  await stateStore.save(
    edited ? editAnalystText(st, "narrativeTimeline", "My story", "alice", "2026-12-01T00:00:00Z") : st,
  );
  const pipeline = new AnalysisPipeline({
    provider: new Fixed(generated),
    stateStore,
    stateLock: new StateLock(),
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  return { pipeline, stateStore };
}

describe("generateNarrative and analyst edits", () => {
  it("writes the narrative when it was never edited", async () => {
    const { pipeline, stateStore } = await setup("Generated story", false);
    expect(await pipeline.generateNarrative("c1")).toEqual({
      narrativeTimeline: "Generated story",
      aiVersionPending: false,
    });
    expect((await stateStore.load("c1")).narrativeTimeline).toBe("Generated story");
  });

  it("keeps an edited narrative, stores the generated one aside and reports the stored text", async () => {
    const { pipeline, stateStore } = await setup("Generated story", true);
    expect(await pipeline.generateNarrative("c1")).toEqual({
      narrativeTimeline: "My story",
      aiVersionPending: true,
    });
    const s = await stateStore.load("c1");
    expect(s.narrativeTimeline).toBe("My story");
    expect(s.analystEdits?.narrativeTimeline?.aiVersion).toBe("Generated story");
  });

  it("an empty generation leaves an edited narrative alone", async () => {
    const { pipeline, stateStore } = await setup("", true);
    expect((await pipeline.generateNarrative("c1")).aiVersionPending).toBe(false);
    expect((await stateStore.load("c1")).analystEdits?.narrativeTimeline?.aiVersion).toBeUndefined();
  });
});
