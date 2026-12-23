// #4077 through the real AI paths: screenshot analysis, the agent connection and CSV extraction with
// its settle and Undo/Redo. The forensic row and its super-timeline copy say the same. Synthetic data.
import { describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { AI_READING_MARKER } from "../../src/analysis/aiPartnerNote.js";
import { captureImportBaseline, releaseImportBaseline } from "../../src/analysis/importBaseline.js";
import {
  applyRedo,
  applyUndo,
  deltaCheckpoint,
  ImportUndoStore,
  pushCheckpoint,
  runUndoStep,
} from "../../src/analysis/importUndo.js";
import { settleForensicImport } from "../../src/routes/importSettle.js";
import { applyAgentDelta } from "../../src/routes/mcpAgentMerge.js";
import { flagCaseLookalikesScoped } from "../../src/routes/importSettleLookalike.js";
import { deltaSchema } from "../../src/analysis/responseSchema.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { AnalyzeResult } from "../../src/providers/provider.js";
import type { CaptureMetadata } from "../../src/types.js";

const AT = "2026-06-02T09:00:00Z";

const upload: ForensicEvent = {
  id: "up",
  timestamp: "2026-06-02T03:30:00Z",
  description: "curl upload to https://files.invalid/",
  severity: "Medium",
  mitreTechniques: ["T1041"],
  relatedFindingIds: [],
  sourceScreenshots: ["export.csv"],
  asset: "ws-lab-07",
};

const staging = {
  id: "e1",
  timestamp: "2026-06-02T03:10:00Z",
  description: "zip of C:\\share",
  severity: "Medium",
  mitreTechniques: ["T1560.001"],
  asset: "ws-lab-07",
};

const reply = JSON.stringify({
  findings: [],
  iocs: [],
  mitreTechniques: [],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "",
  summary: "",
  forensicEvents: [staging],
});

async function world(rows: ForensicEvent[] = [upload]) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-ai-reading-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  await stateStore.save({ ...emptyState("c1"), forensicTimeline: rows });
  await superTimelineStore.append("c1", rows);
  const stateLock = new StateLock();
  const pipeline = new AnalysisPipeline({
    provider: {
      name: "fixed",
      model: "fixed-1",
      analyze: async (): Promise<AnalyzeResult> => ({ rawText: reply }),
    },
    stateStore,
    stateLock,
    superTimelineStore,
    imageLoader: async () => ({ mimeType: "image/png", base64: "" }),
  });
  const both = async () => ({
    forensic: (await stateStore.load("c1")).forensicTimeline.find((e) => e.id === "up")!,
    copy: (await superTimelineStore.get("c1", "up"))!,
  });
  return { cases, stateStore, superTimelineStore, stateLock, pipeline, both };
}

const expectNoted = ({ forensic, copy }: { forensic: ForensicEvent; copy: ForensicEvent }) => {
  expect(forensic.severity).toBe("High");
  expect(forensic.description).toContain(AI_READING_MARKER);
  expect(copy.description).toBe(forensic.description);
  expect(copy.severity).toBe("Medium");
};

describe("the AI reading note through the AI paths (#4077)", () => {
  it("screenshot analysis notes the imported upload in both records", async () => {
    const w = await world();
    await w.pipeline.analyzeWindow("c1", [
      {
        caseId: "c1",
        sequenceNumber: 1,
        screenshotFile: "shot-1.png",
        timestamp: AT,
        tabTitle: "console",
        url: "https://console.invalid/",
        isDuplicate: false,
      } as unknown as CaptureMetadata,
    ]);
    expectNoted(await w.both());
  });

  it("the agent connection notes it too", async () => {
    const w = await world();
    const deps = {
      store: w.cases,
      options: { stateStore: w.stateStore, superTimelineStore: w.superTimelineStore },
      importLock: new StateLock(),
      runStateExclusive: <X>(c: string, fn: () => Promise<X>) => w.stateLock.runExclusive(c, fn),
      pushImportCheckpoint: async () => {},
      serverLogger: { warn: () => {} },
    } as unknown as Parameters<typeof applyAgentDelta>[0];
    await applyAgentDelta(deps, "c1", "test-agent", deltaSchema.parse(JSON.parse(reply)));
    expectNoted(await w.both());
  });

  it("a CSV extraction notes it at settle, Undo removes it from both, Redo puts it back", async () => {
    const w = await world();
    const undoStore = new ImportUndoStore(w.cases);
    const before = await w.stateStore.load("c1");
    const baseline = await captureImportBaseline(w.stateStore, "c1");
    await w.pipeline.analyzeCsv("c1", "time,command\n2026-06-02T03:10:00Z,zip\n", {
      label: "staging.csv",
      idPrefix: "m1",
      importedAt: AT,
    });
    await settleForensicImport(
      { stateStore: w.stateStore, superTimelineStore: w.superTimelineStore, autoTagImported: async () => {} },
      "c1",
      baseline,
    );
    await releaseImportBaseline(w.stateStore, baseline);
    expectNoted(await w.both());
    const checkpoint = deltaCheckpoint("csv", AT, before, await w.stateStore.load("c1"));
    await undoStore.mutate("c1", (stack) => ({
      stack: pushCheckpoint(stack, checkpoint),
      result: undefined,
    }));
    const step = (s: typeof applyUndo) =>
      runUndoStep(
        {
          undoStore,
          stateStore: w.stateStore,
          superTimeline: w.superTimelineStore,
          importLock: { runExclusive: <T>(_c: string, fn: () => Promise<T>) => fn() },
          runStateExclusive: <T>(_c: string, fn: () => Promise<T>) => fn(),
        },
        "c1",
        s,
      );

    await step(applyUndo);
    const undone = await w.both();
    expect(undone.forensic.description).toBe(upload.description);
    expect(undone.copy.description).toBe(upload.description);
    await step(applyRedo);
    expectNoted(await w.both());
  });
});

describe("a look-alike raise that only an AI reading supports (#4077)", () => {
  const created: ForensicEvent = {
    ...upload,
    description: "A user account was created (EID 4720) - TargetUserName=jsm1th @ ws-lab-07",
    mitreTechniques: [],
  };
  const known = (extra: Partial<ForensicEvent>): ForensicEvent => ({
    ...upload,
    id: "known",
    description: "Sign-in - TargetUserName=jsmith @ ws-lab-07",
    mitreTechniques: [],
    ...extra,
  });
  const flagged = async (pool: ForensicEvent[]) => {
    const w = await world([created, ...pool]);
    await flagCaseLookalikesScoped(w.stateStore, "c1", [created]);
    return (await w.both()).forensic.description;
  };

  it("says so when only an AI row names the imitated account", async () => {
    const description = await flagged([known({ aiExtraction: "screenshot" })]);
    expect(description).toContain("[look-alike account:");
    expect(description).toContain(AI_READING_MARKER);
  });

  it("names the imported account when an AI-only one would sort first", async () => {
    const description = await flagged([
      known({ aiExtraction: "log", description: "Sign-in - TargetUserName=jsm1ti @ ws-lab-07" }),
      known({ id: "k2" }),
    ]);
    expect(description).toContain('case account "jsmith"');
    expect(description).not.toContain(AI_READING_MARKER);
  });

  it("says nothing when an imported row names it too", async () => {
    const description = await flagged([known({ aiExtraction: "log" }), known({ id: "k2" })]);
    expect(description).toContain("[look-alike account:");
    expect(description).not.toContain(AI_READING_MARKER);
  });
});
