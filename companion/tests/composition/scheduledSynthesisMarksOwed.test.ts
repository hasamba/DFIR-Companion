// #3818: a case synthesized before gets new evidence, and the server stops inside the auto-synthesis
// debounce (or while the follow-up run waits in the queue). Nothing held that run but memory, so after
// the restart the pill read "up to date" over evidence the model never saw. The owed run is now
// persisted as the #1599 out-of-date marker, and the run that follows clears it.
import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SynthMetaStore } from "../../src/analysis/synthMeta.js";
import { SYNTHESIS_OWED_REASON } from "../../src/analysis/aiState.js";
import { skipUnchanged } from "../../src/analysis/ai/synthesisSkip.js";
import { createCaptureAnalysis } from "../../src/composition/captureAnalysis.js";
import { createApp } from "../../src/server.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import type { FindingsDiff } from "../../src/analysis/findingsDiff.js";
import { pollFor } from "../helpers/poll.js";

const emptyDiff = (): FindingsDiff => ({ added: [], removed: [], severityChanged: [] });

function ev(id: string): ForensicEvent {
  return {
    id,
    timestamp: "2026-04-22T11:41:00Z",
    description: "d",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: "WIN11",
    sources: ["Sysmon"],
  };
}

async function seededCase(status?: "closed") {
  const root = await mkdtemp(join(tmpdir(), "dfir-owed-mark-"));
  const store = new CaseStore(root);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(store);
  const s = emptyState("c1");
  s.forensicTimeline.push(ev("e1"), ev("e2"));
  await stateStore.save(s);
  const synthMetaStore = new SynthMetaStore(store);
  await synthMetaStore.record("c1", emptyDiff(), "2026-04-22T12:00:00Z");
  if (status) await store.setCaseStatus("c1", status);
  return { root, store, stateStore, synthMetaStore };
}

/** A fake run that behaves like the real one: start revision read first, then the run recorded. */
function recordingPipeline(meta: SynthMetaStore, provider = true) {
  const runs: string[] = [];
  const pipeline = {
    hasSynthesisProvider: () => provider,
    synthesize: async (caseId: string) => {
      const startRevision = await meta.revision(caseId);
      await meta.record(caseId, emptyDiff(), new Date().toISOString(), {
        durationMs: 0,
        eventCount: 0,
        iocCount: 0,
        startRevision,
      });
      runs.push(caseId);
      return {};
    },
  } as unknown as AnalysisPipeline;
  return { pipeline, runs };
}

function analysisFor(
  h: Awaited<ReturnType<typeof seededCase>>,
  pipeline: AnalysisPipeline,
  debounceMs: number,
) {
  return createCaptureAnalysis({
    store: h.store,
    options: {
      pipeline,
      synthMetaStore: h.synthMetaStore,
      autoSynthesize: true,
      autoSynthesizeDebounceMs: debounceMs,
    },
    hasAiProvider: () => true,
    getControl: async () => ({ enabled: true, lastAnalyzedSeq: 0 }),
    setControl: async () => ({ enabled: true, lastAnalyzedSeq: 0 }),
    recordAiError: () => {},
    autoEnrichIfEnabled: () => {},
    dispatchNotify: () => {},
  });
}

describe("a synthesis owed across a restart (#3818)", () => {
  it("a restart inside the debounce reads out of date, not up to date", async () => {
    const h = await seededCase();
    const { pipeline } = recordingPipeline(h.synthMetaStore);
    const analysis = analysisFor(h, pipeline, 60_000);
    analysis.scheduleSynthesis("c1");
    await pollFor("the owed marker", async () => (await h.synthMetaStore.load("c1")).outOfDate ?? null);
    expect((await h.synthMetaStore.load("c1")).outOfDate?.reason).toBe(SYNTHESIS_OWED_REASON);

    // The "restarted" server: a new app on the same cases root, with no timer in memory.
    const app = createApp(h.store, { stateStore: h.stateStore, aiConfigured: true });
    const res = await request(app).get("/cases/c1/ai-state");
    expect(res.body).toMatchObject({ state: "idle", outOfDate: true });
    expect(res.body.detail).toContain("out of date");
    analysis.dispose();
  });

  it("the run that follows the debounce clears the marker", async () => {
    const h = await seededCase();
    const { pipeline, runs } = recordingPipeline(h.synthMetaStore);
    const analysis = analysisFor(h, pipeline, 1);
    analysis.scheduleSynthesis("c1");
    await pollFor("the synthesis run", async () => (runs.length > 0 ? true : null));
    expect((await h.synthMetaStore.load("c1")).outOfDate ?? null).toBeNull();
  });

  it("an import follow-up run marks the debt and clears it when it is recorded", async () => {
    const h = await seededCase();
    const { pipeline, runs } = recordingPipeline(h.synthMetaStore);
    const analysis = analysisFor(h, pipeline, 60_000);
    analysis.resynthesizeInBackground("c1");
    await pollFor("the synthesis run", async () => (runs.length > 0 ? true : null));
    const meta = await h.synthMetaStore.load("c1");
    expect(meta.revision, "the owed mark was written before the run").toBeGreaterThan(0);
    expect(meta.outOfDate ?? null).toBeNull();
  });

  it("writes nothing into a closed case", async () => {
    const h = await seededCase("closed");
    const before = await h.synthMetaStore.load("c1");
    const { pipeline } = recordingPipeline(h.synthMetaStore);
    const analysis = analysisFor(h, pipeline, 60_000);
    analysis.scheduleSynthesis("c1");
    await new Promise((r) => setTimeout(r, 50));
    expect(await h.synthMetaStore.load("c1")).toEqual(before);
    analysis.dispose();
  });

  it("marks nothing when no synthesis provider will run it", async () => {
    const h = await seededCase();
    const before = await h.synthMetaStore.load("c1");
    const { pipeline } = recordingPipeline(h.synthMetaStore, false);
    const analysis = analysisFor(h, pipeline, 60_000);
    analysis.scheduleSynthesis("c1");
    await new Promise((r) => setTimeout(r, 50));
    expect(await h.synthMetaStore.load("c1")).toEqual(before);
  });
});

// A window that added nothing new still kicks a run, which then skips on unchanged inputs. That skip
// pays the owed debt; it fixes nothing else, so other markers stay.
describe("the unchanged-input skip (#3818)", () => {
  it("clears an owed marker the run's start revision covers", async () => {
    const h = await seededCase();
    await h.synthMetaStore.markOutOfDate("c1", SYNTHESIS_OWED_REASON);
    const start = await h.synthMetaStore.revision("c1");
    await skipUnchanged(h.synthMetaStore, "c1", emptyState("c1"), start, {});
    expect((await h.synthMetaStore.load("c1")).outOfDate ?? null).toBeNull();
  });

  it("keeps a failure marker, an owed mark newer than the run, and writes nothing on a dry run", async () => {
    const h = await seededCase();
    await h.synthMetaStore.markOutOfDate("c1", "last synthesis failed");
    await skipUnchanged(h.synthMetaStore, "c1", emptyState("c1"), 99, {});
    expect((await h.synthMetaStore.load("c1")).outOfDate?.reason).toBe("last synthesis failed");

    const start = await h.synthMetaStore.revision("c1");
    await h.synthMetaStore.markOutOfDate("c1", SYNTHESIS_OWED_REASON);
    await skipUnchanged(h.synthMetaStore, "c1", emptyState("c1"), start, {});
    expect((await h.synthMetaStore.load("c1")).outOfDate?.reason).toBe(SYNTHESIS_OWED_REASON);

    await skipUnchanged(h.synthMetaStore, "c1", emptyState("c1"), 99, { dryRun: true });
    expect((await h.synthMetaStore.load("c1")).outOfDate?.reason).toBe(SYNTHESIS_OWED_REASON);
  });
});
