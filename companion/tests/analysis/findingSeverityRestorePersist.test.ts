import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { SynthMetaStore } from "../../src/analysis/synthMeta.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { emptyState, type Finding, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import {
  FindingSeverityRestoreStore,
  severityRestoredOf,
  type SeverityRestoreRecord,
} from "../../src/analysis/findingSeverityRestore.js";
import type { AIProvider, AnalyzeResult } from "../../src/providers/provider.js";

// #3347: the severity-restore route writes its record inside the case's state lock. A synthesis that
// graded before that write and saves after it must still apply the restore to the findings it saves,
// so the persist step re-reads the restore records under the lock.

// f2 says its own subject is not in the evidence and guesses at it: the self-disclaimed gate caps it.
const CAPPED = {
  id: "f2",
  severity: "High",
  confidence: 90,
  title: "Ransomware encryption of the file server",
  description: "Ransomware may have encrypted the file server. The file server is not in the evidence.",
  relatedIocs: [],
  mitreTechniques: [],
  relatedEventIds: ["e1"],
  status: "open",
};

class FixedProvider implements AIProvider {
  readonly name = "fixed";
  readonly model = "fixed-model";
  async analyze(): Promise<AnalyzeResult> {
    return {
      rawText: JSON.stringify({
        findings: [CAPPED],
        iocs: [],
        mitreTechniques: [],
        attackerPath: "p",
        summary: "s",
        forensicEvents: [],
        threadsOpened: [],
        threadsClosed: [],
        timelineNote: "",
      }),
    };
  }
}

/** A restore store whose next read runs a hook right after it returns (the route landing mid-run). */
class HookedRestoreStore extends FindingSeverityRestoreStore {
  afterNextLoad: (() => Promise<void>) | null = null;
  override async load(caseId: string): Promise<SeverityRestoreRecord[]> {
    const records = await super.load(caseId);
    const hook = this.afterNextLoad;
    this.afterNextLoad = null;
    if (hook) await hook();
    return records;
  }
}

const ev: ForensicEvent = {
  id: "e1",
  timestamp: "2026-09-24T09:04:00Z",
  description: "vssadmin delete shadows /all",
  severity: "Medium",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "ws-01.example.com",
  sources: ["Velociraptor"],
};

async function setup() {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-sev-restore-persist-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const state = emptyState("c1");
  state.forensicTimeline = [ev];
  await stateStore.save(state);
  const restoreStore = new HookedRestoreStore(cases);
  const provider = new FixedProvider();
  const pipeline = new AnalysisPipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    stateLock: new StateLock(),
    synthMetaStore: new SynthMetaStore(cases),
    findingSeverityRestoreStore: restoreStore,
    imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
  });
  const find = async (id: string): Promise<Finding> =>
    (await stateStore.load("c1")).findings.find((x) => x.id === id) as Finding;
  return { pipeline, restoreStore, find };
}

describe("a severity restore that lands during a synthesis run (#3347)", () => {
  it("is applied to the findings the run saves", async () => {
    const { pipeline, restoreStore, find } = await setup();
    await pipeline.synthesize("c1", { force: true });
    const capped = await find("f2");
    expect(capped.severity).toBe("Medium");

    // The run grades with no restore on file; the restore lands before it saves.
    restoreStore.afterNextLoad = async () => {
      await restoreStore.restore("c1", "f2", { semanticKey: capped.semanticKey ?? "", by: "Alice" });
    };
    await pipeline.synthesize("c1", { force: true });
    const saved = await find("f2");
    expect(saved.severity).toBe("High");
    expect(severityRestoredOf(saved)?.by).toBe("Alice");
  });

  it("an undo that lands during the run caps the finding again", async () => {
    const { pipeline, restoreStore, find } = await setup();
    await pipeline.synthesize("c1", { force: true });
    await restoreStore.restore("c1", "f2", {
      semanticKey: (await find("f2")).semanticKey ?? "",
      by: "Alice",
    });
    await pipeline.synthesize("c1", { force: true });
    expect((await find("f2")).severity).toBe("High");

    restoreStore.afterNextLoad = async () => {
      await restoreStore.clear("c1", "f2");
    };
    await pipeline.synthesize("c1", { force: true });
    const saved = await find("f2");
    expect(saved.severity).toBe("Medium");
    expect(severityRestoredOf(saved)).toBeUndefined();
  });
});
