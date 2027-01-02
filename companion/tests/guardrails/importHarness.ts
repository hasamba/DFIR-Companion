// Runs one file through the product's own dispatch (composition/importIngest.ts) and real pipeline, in
// this process: no server, no route, no demote. Every event the importer made is still in the state.
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createImportDebugRecorder, type ImportDebugSummary } from "../../src/analysis/importDebug.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { createImportIngest, type ImportIngestDeps } from "../../src/composition/importIngest.js";
import type { ForensicEvent, InvestigationState } from "../../src/analysis/stateTypes.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import type { ImportSample } from "./importSampleKit.js";

export interface Parsed {
  events: ForensicEvent[];
  iocs: InvestigationState["iocs"];
  /** What the importer wrote to the case's activity list about this import. */
  notes: string[];
  counts: ImportDebugSummary["counts"];
  skipped: Record<string, number>;
  omitted: Record<string, number>;
}

export interface ImportHarness {
  /** `times`: how often the same file is imported into the one case. */
  parse(s: Pick<ImportSample, "kind" | "file">, text: string, times?: number): Promise<Parsed>;
  stop(): Promise<void>;
}

export async function startImportHarness(): Promise<ImportHarness> {
  const root = await mkdtemp(join(tmpdir(), "dfir-guard-parse-"));
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  const pipeline = new AnalysisPipeline({
    stateStore,
    superTimelineStore,
    cloudRecordStore: new CloudRecordStore(cases),
    imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
  });
  const ingest = createImportIngest({
    store: cases,
    options: { pipeline, stateStore, superTimelineStore },
    recordImporterRun: () => {},
    redactErr: String,
  } as unknown as ImportIngestDeps);
  let n = 0;
  return {
    async parse(s, text, times = 1) {
      const caseId = `p${++n}`;
      await cases.createCase({ caseId, name: "n", investigator: "alice", aiProvider: null });
      const debug = createImportDebugRecorder();
      for (let i = 1; i <= times; i++)
        await ingest.dispatchImport(s.kind, caseId, text, {
          label: s.file,
          idPrefix: `t${i}`,
          importedAt: "2031-02-03T04:05:06.000Z",
          debug,
        });
      const state = await stateStore.load(caseId);
      const { counts, skipped, omitted } = debug.summary();
      // A format whose rows are lab output writes them to the super-timeline only.
      const known = new Set(state.forensicTimeline.map((e) => e.id));
      const extra = (await superTimelineStore.collect(caseId, (e) => e)).filter((e) => !known.has(e.id));
      return {
        events: [...state.forensicTimeline, ...extra],
        iocs: state.iocs,
        notes: state.timeline.map((t) => t.description),
        counts,
        skipped,
        omitted,
      };
    },
    stop: () => rm(root, { recursive: true, force: true }),
  };
}
