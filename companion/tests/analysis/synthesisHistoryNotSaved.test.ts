// The findings are saved before the synthesis history card. A card that cannot be saved must not fail
// the run: the analyst is told what was not saved, the run's notices still go out, and the same inputs
// are not paid for again.
import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { onSynthMetaNotSaved, SynthMetaStore } from "../../src/analysis/synthMeta.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import type { AIProvider, AnalyzeResult } from "../../src/providers/provider.js";

class CountingProvider implements AIProvider {
  readonly name = "fixed";
  readonly model = "fixed-model";
  calls = 0;
  async analyze(): Promise<AnalyzeResult> {
    this.calls += 1;
    const rawText = JSON.stringify({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      attackerPath: "p",
      summary: "s",
      forensicEvents: [],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
    });
    return { rawText };
  }
}

class FailingRecord extends SynthMetaStore {
  override record(): ReturnType<SynthMetaStore["record"]> {
    return Promise.reject(Object.assign(new Error("denied"), { code: "EACCES" }));
  }
}

describe("a synthesis history card that cannot be saved", () => {
  it("leaves the run successful, warns, notifies, and does not re-run the same inputs", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-synth-nosave-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const stateStore = new StateStore(cases);
    const state = emptyState("c1");
    state.forensicTimeline = [
      {
        id: "e1",
        timestamp: "2026-09-24T09:04:00Z",
        description: "vssadmin delete shadows /all",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
        sources: ["Velociraptor"],
      },
    ];
    await stateStore.save(state);
    const warnings: string[] = [];
    onSynthMetaNotSaved(cases.casesRoot, (_caseId, warning) => warnings.push(warning));
    let notified = 0;
    let pushed = 0;
    const provider = new CountingProvider();
    const pipeline = new AnalysisPipeline({
      provider,
      synthesisProvider: provider,
      stateStore,
      synthMetaStore: new FailingRecord(cases),
      onSynth: () => void (notified += 1),
      onState: () => void (pushed += 1),
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
    });

    await pipeline.synthesize("c1");
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toMatch(/Not saved: this run's synthesis history/);
    expect(notified).toBe(1);
    expect(pushed).toBeGreaterThan(0);

    const paid = provider.calls;
    await pipeline.synthesize("c1");
    expect(provider.calls).toBe(paid);
  });
});
