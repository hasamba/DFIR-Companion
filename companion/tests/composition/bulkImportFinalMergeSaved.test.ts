import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { TaggerStore } from "../../src/analysis/taggerStore.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { AnalysisRunStore } from "../../src/analysis/analysisRunStore.js";
import { MockProvider } from "../../src/providers/provider.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import type { InvestigationState } from "../../src/analysis/stateTypes.js";
import { buildBulkImportSink } from "../../src/composition/bulkImportSink.js";
import type { BulkImportSink } from "../../src/analysis/ingest/velociraptorBulk.js";

// #3583: the batched import's final merge is its commit point, and "saved" is that point. A
// failure after the save (the dashboard notice, the reload behind it) is logged and keeps the
// import; a write whose outcome is unknown is checked against the case before anything is rolled
// back. Only a merge that did not save rolls the run's rows back.

const IMPORTED_AT = "2026-09-20T07:00:00.000Z";
const LABEL = "0021_velo-flow_Windows.NTFS.MFT.json";
const PROMOTED_PATH = "\\\\.\\C:\\Windows\\Temp\\dropper.ps1";
const RULES = `temp-ps1:
  any:
    - { field: path, contains: ['\\Windows\\Temp\\'] }
  tags: ['temp-script']
  mitre: ['T1059.001']
  severity: High
`;
const BULK_NOTE = /Velociraptor import .*bulk path/;

function name(n: number): string {
  return n.toString(26).replace(/[0-9]/g, (d) => "qrstuvwxyz"[Number(d)]);
}

function mftRow(n: number, path = `\\\\.\\C:\\Users\\u\\${name(n)}.txt`) {
  const t = new Date(Date.UTC(2026, 0, 1, 0, 0, n)).toISOString();
  return {
    EntryNumber: n,
    InUse: true,
    OSPath: path,
    FileName: path.slice(path.lastIndexOf("\\") + 1),
    FileSize: 10,
    IsDir: false,
    Created0x10: t,
    LastModified0x10: t,
    LastRecordChange0x10: t,
    LastAccess0x10: t,
  };
}

function importInput(): string {
  const rows = Array.from({ length: 60 }, (_, i) => mftRow(i + 1));
  rows[40] = mftRow(41, PROMOTED_PATH);
  return JSON.stringify({ "Windows.NTFS.MFT": rows });
}

let dir: string;
let cases: CaseStore;
let stateStore: StateStore;
let superStore: SuperTimelineStore;
let tagsStore: TagsStore;
let runStore: AnalysisRunStore;
let sink: BulkImportSink;
let logs: string[];

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-bulk-saved-"));
  cases = new CaseStore(dir);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  superStore = new SuperTimelineStore(cases);
  tagsStore = new TagsStore(cases, superStore);
  runStore = new AnalysisRunStore(cases, { appVersion: "0.0.0" });
  const def = join(dir, "default.yaml");
  await writeFile(def, RULES);
  logs = [];
  delete process.env.TAGGER_AUTO;
  delete process.env.TAGGER_SCOPE;
  delete process.env.DFIR_FORENSIC_MIN_SEVERITY;
  sink = buildBulkImportSink({
    stateStore,
    superTimelineStore: superStore,
    taggerStore: new TaggerStore(join(dir, "user.yaml"), [def]),
    tagsStore,
    analysisRunStore: runStore,
    forensicGateControlStore: new ForensicGateControlStore(cases),
    log: (m) => logs.push(m),
    env: { ...process.env, DFIR_IMPORT_BULK_MIN_MB: "0", DFIR_IMPORT_BATCH_ROWS: "25" },
  })!;
});

afterEach(async () => {
  vi.restoreAllMocks();
  await rm(dir, { recursive: true, force: true });
});

function makePipeline(
  o: {
    incremental?: boolean;
    onState?: (s: InvestigationState) => void;
    onStateChanged?: (caseId: string) => void;
  } = {},
): AnalysisPipeline {
  return new AnalysisPipeline({
    provider: new MockProvider("mock", "{}"),
    stateStore,
    superTimelineStore: superStore,
    bulkImportSink: sink,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    ...(o.incremental ? { incrementalMerge: true } : {}),
    ...(o.onState ? { onState: o.onState } : {}),
    ...(o.onStateChanged ? { onStateChanged: o.onStateChanged } : {}),
  });
}

function runImport(p: AnalysisPipeline, progress?: [number, number][]) {
  return p.importVelociraptor("c1", importInput(), {
    label: LABEL,
    idPrefix: "21",
    importedAt: IMPORTED_AT,
    ...(progress ? { onProgress: (d: number, t: number) => void progress.push([d, t]) } : {}),
  });
}

// An earlier import, so the case carries a settled merge index and the bulk import's final merge
// can take the incremental path.
async function seedIndexedCase(p: AnalysisPipeline): Promise<void> {
  const rows = [mftRow(1, "\\\\.\\C:\\Windows\\Temp\\seed.ps1")];
  await p.importVelociraptor("c1", JSON.stringify({ "Windows.NTFS.MFT": rows }), {
    label: "0001_seed_Windows.NTFS.MFT.json",
    idPrefix: "1",
    importedAt: "2026-09-19T07:00:00.000Z",
  });
  logs.length = 0;
}

async function snapshot() {
  const state = await stateStore.load("c1");
  const superRows = await superStore.query("c1", { limit: 1000 });
  return {
    forensicPaths: state.forensicTimeline.map((e) => e.path),
    notes: state.timeline.filter((t) => BULK_NOTE.test(t.description)).length,
    iocs: state.iocs.length,
    superTotal: superRows.total,
    tags: (await tagsStore.load("c1")).length,
    runs: (await runStore.list("c1")).length,
  };
}

const hasBulkNote = (s: Pick<InvestigationState, "timeline">) =>
  s.timeline.some((t) => BULK_NOTE.test(t.description));

// Wrap one store write so that only the final merge's write (the one carrying the bulk note) is
// faulted: "before" fails without writing, "after" writes and then fails (a lost acknowledgement).
function faultFinalWrite(
  method: "save" | "saveFullForMerge" | "mergeApply",
  when: "before" | "after",
  msg: string,
) {
  const real = (StateStore.prototype[method] as (...a: unknown[]) => Promise<unknown>).bind(stateStore);
  return vi.spyOn(stateStore, method as "save").mockImplementation((async (...args: unknown[]) => {
    const first = args[0] as InvestigationState | string;
    const state = typeof first === "string" ? (args[1] as { overview: InvestigationState }).overview : first;
    if (!hasBulkNote(state)) return real(...args);
    if (when === "after") await real(...args);
    throw new Error(msg);
  }) as never);
}

const throwOnBulkNote = (s: InvestigationState) => {
  if (s.timeline.some((t) => BULK_NOTE.test(t.description))) throw new Error("notice failed");
};

async function expectKept(before: Awaited<ReturnType<typeof snapshot>>): Promise<void> {
  const after = await snapshot();
  expect(after.forensicPaths).toEqual([...before.forensicPaths, PROMOTED_PATH]);
  expect(after.notes).toBe(before.notes + 1);
  expect(after.superTotal).toBe(before.superTotal + 60);
  expect(after.tags).toBe(before.tags + 1);
  expect(after.runs).toBe(before.runs + 1);
  expect(logs.some((l) => /bulk FAILED/.test(l))).toBe(false);
}

async function expectRolledBack(before: Awaited<ReturnType<typeof snapshot>>): Promise<void> {
  expect(await snapshot()).toEqual(before);
  expect(logs.at(-1)).toMatch(/bulk FAILED after the batches, in the final merge/);
}

describe("batched import — a failure after the final merge saved keeps the import (#3583)", () => {
  it("minimal wiring: the state notice throws after the save", async () => {
    const before = await snapshot();
    const progress: [number, number][] = [];
    const state = await runImport(makePipeline({ onState: throwOnBulkNote }), progress);
    expect(state.timeline.some((t) => BULK_NOTE.test(t.description))).toBe(true);
    await expectKept(before);
    expect(logs.some((l) => /the final merge saved; its notice failed: notice failed/.test(l))).toBe(true);
    expect(progress.at(-1)).toEqual([1, 1]);
    // The case is not left locked: the next import runs and commits.
    await makePipeline().importVelociraptor("c1", importInput(), {
      label: "0022_velo-flow_Windows.NTFS.MFT.json",
      idPrefix: "22",
      importedAt: "2026-09-20T08:00:00.000Z",
    });
    expect((await snapshot()).runs).toBe(before.runs + 2);
  });

  it("pipeline merge, full path: the state notice throws after the save", async () => {
    const before = await snapshot();
    await runImport(makePipeline({ incremental: true, onState: throwOnBulkNote }));
    await expectKept(before);
  });

  it("pipeline merge, incremental path: the case-changed notice throws after the write", async () => {
    await seedIndexedCase(makePipeline({ incremental: true }));
    const before = await snapshot();
    const apply = vi.spyOn(stateStore, "mergeApply");
    await runImport(
      makePipeline({
        incremental: true,
        onStateChanged: () => {
          throw new Error("notice failed");
        },
      }),
    );
    expect(apply).toHaveBeenCalled();
    await expectKept(before);
  });

  it("pipeline merge, incremental path: the reload behind the notice fails", async () => {
    await seedIndexedCase(makePipeline({ incremental: true }));
    const before = await snapshot();
    const p = makePipeline({ incremental: true, onState: () => {} });
    const realApply = StateStore.prototype.mergeApply.bind(stateStore);
    const realLoad = StateStore.prototype.load.bind(stateStore);
    let reloadFails = false;
    const apply = vi.spyOn(stateStore, "mergeApply").mockImplementation(async (...args) => {
      const out = await realApply(...args);
      reloadFails = true; // the next load is the reload behind the notice
      return out;
    });
    vi.spyOn(stateStore, "load").mockImplementation(async (...args) => {
      if (!reloadFails) return realLoad(...args);
      reloadFails = false;
      throw new Error("reload failed");
    });
    await runImport(p);
    expect(apply).toHaveBeenCalled();
    vi.restoreAllMocks();
    expect(logs.some((l) => /its notice failed: reload failed/.test(l))).toBe(true);
    await expectKept(before);
  });
});

describe("batched import — a write whose outcome is unknown is checked, not guessed (#3583)", () => {
  it("an incremental write that committed and then failed keeps the import", async () => {
    await seedIndexedCase(makePipeline({ incremental: true }));
    const before = await snapshot();
    faultFinalWrite("mergeApply", "after", "worker reply lost");
    await runImport(makePipeline({ incremental: true }));
    await expectKept(before);
  });

  it("an incremental write that failed without committing rolls the run back", async () => {
    await seedIndexedCase(makePipeline({ incremental: true }));
    const before = await snapshot();
    faultFinalWrite("mergeApply", "before", "disk I/O error");
    await expect(runImport(makePipeline({ incremental: true }))).rejects.toThrow(/disk I\/O error/);
    await expectRolledBack(before);
  });

  it("a full save that committed and then failed keeps the import", async () => {
    const before = await snapshot();
    faultFinalWrite("saveFullForMerge", "after", "worker reply lost");
    await runImport(makePipeline({ incremental: true }));
    await expectKept(before);
  });

  it("a full save that failed without committing rolls the run back", async () => {
    const before = await snapshot();
    faultFinalWrite("saveFullForMerge", "before", "disk I/O error");
    await expect(runImport(makePipeline({ incremental: true }))).rejects.toThrow(/disk I\/O error/);
    await expectRolledBack(before);
  });

  it("minimal wiring: a save that committed and then failed keeps the import", async () => {
    const before = await snapshot();
    faultFinalWrite("save", "after", "worker reply lost");
    await runImport(makePipeline());
    await expectKept(before);
  });

  it("an outcome that cannot be checked keeps the rows, records no run and reports failed", async () => {
    await seedIndexedCase(makePipeline({ incremental: true }));
    const before = await snapshot();
    faultFinalWrite("mergeApply", "before", "disk I/O error");
    vi.spyOn(stateStore, "loadOverviewWithoutIocs").mockRejectedValue(new Error("database is locked"));
    const capPass = vi.spyOn(sink, "commitSuperCap");
    await expect(runImport(makePipeline({ incremental: true }))).rejects.toThrow(
      /final save could not be confirmed \(disk I\/O error\); its rows are kept/,
    );
    vi.restoreAllMocks();
    const after = await snapshot();
    expect(after.superTotal).toBe(before.superTotal + 60);
    expect(after.forensicPaths).toEqual([...before.forensicPaths, PROMOTED_PATH]);
    expect(after.runs).toBe(before.runs); // no record claims a commit that may not have happened
    expect(capPass).not.toHaveBeenCalled(); // and no cap pass evicts older rows for it
    expect(logs.some((l) => /rolled back/.test(l))).toBe(false);
    expect(logs.some((l) => /final save could not be confirmed/.test(l))).toBe(true);
  });
});
