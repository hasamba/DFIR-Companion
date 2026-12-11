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
import { createImportDebugRecorder, type ImportDebugRecorder } from "../../src/analysis/importDebug.js";
import { MockProvider } from "../../src/providers/provider.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { buildBulkImportSink } from "../../src/composition/bulkImportSink.js";
import { runVelociraptorBulk, type BulkImportSink } from "../../src/analysis/ingest/velociraptorBulk.js";

// #3576: a failed batched Velociraptor import leaves the case unchanged — its analysis-runs list
// included. The run record is written only once the run has committed, and every step after the
// batches that runs before the commit point is inside a rollback scope.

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

// Letters, not digits: rows whose names differ only by a number fold into one event.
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

let dir: string;
let stateStore: StateStore;
let superStore: SuperTimelineStore;
let tagsStore: TagsStore;
let runStore: AnalysisRunStore;
let sink: BulkImportSink;
let logs: string[];
let logFailsOn: RegExp | null;
let onTags: (caseId: string) => void;
let pipeline: AnalysisPipeline;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-bulk-record-"));
  const cases = new CaseStore(dir);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  superStore = new SuperTimelineStore(cases);
  tagsStore = new TagsStore(cases, superStore);
  runStore = new AnalysisRunStore(cases, { appVersion: "0.0.0" });
  const def = join(dir, "default.yaml");
  await writeFile(def, RULES);
  logs = [];
  logFailsOn = null;
  onTags = () => {};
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
    onTags: (caseId) => onTags(caseId),
    log: (m) => {
      logs.push(m);
      if (logFailsOn?.test(m)) throw new Error("log write failed");
    },
    env: { ...process.env, DFIR_IMPORT_BULK_MIN_MB: "0", DFIR_IMPORT_BATCH_ROWS: "25" },
  })!;
  pipeline = new AnalysisPipeline({
    provider: new MockProvider("mock", "{}"),
    stateStore,
    superTimelineStore: superStore,
    bulkImportSink: sink,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  // What the case held before: one raw row, an analyst tag on it, and one earlier analysis run.
  await superStore.append("c1", [
    {
      id: "old-1",
      timestamp: IMPORTED_AT,
      description: "earlier evidence",
      severity: "Info",
      sources: ["x"],
      importBatchId: "run-old",
    } as never,
  ]);
  await tagsStore.add("c1", {
    targetType: "event",
    targetId: "old-1",
    author: "alice",
    label: "key-evidence",
  });
  await runStore.record("c1", {
    kind: "deterministic",
    startedAt: IMPORTED_AT,
    finishedAt: IMPORTED_AT,
    versions: { schema: "earlier/v1" },
    input: { artifacts: [], eventIds: [], entityIds: [], selectionHash: "0".repeat(64) },
    output: { entityIds: [], hashes: [], claims: [] },
  });
});

afterEach(async () => {
  vi.restoreAllMocks();
  await rm(dir, { recursive: true, force: true });
});

// 60 rows in 3 batches; one row the tagger raises to High, so the forensic table and the tags get
// a row and a tag from the run — the rollback cannot pass by having nothing to remove.
function importInput(): string {
  const rows = Array.from({ length: 60 }, (_, i) => mftRow(i + 1));
  rows[40] = mftRow(41, PROMOTED_PATH);
  return JSON.stringify({ "Windows.NTFS.MFT": rows });
}

function runImport(extra: { onProgress?: (d: number, t: number) => void; debug?: ImportDebugRecorder } = {}) {
  return pipeline.importVelociraptor("c1", importInput(), {
    label: LABEL,
    idPrefix: "21",
    importedAt: IMPORTED_AT,
    ...extra,
  });
}

function runSuperOnly(
  extra: {
    onProgress?: (d: number, t: number) => void;
    signal?: AbortSignal;
    debug?: ImportDebugRecorder;
  } = {},
) {
  const { debug, ...rest } = extra;
  return runVelociraptorBulk(
    sink,
    "c1",
    importInput(),
    {
      label: LABEL,
      idPrefix: "F.ABC-Windows.NTFS.MFT",
      importedAt: IMPORTED_AT,
      velociraptor: { artifact: "Windows.NTFS.MFT", ...(debug ? { debug } : {}) },
      ...rest,
    },
    "super-only",
  );
}

async function snapshot() {
  const state = await stateStore.load("c1");
  const superRows = await superStore.query("c1", { limit: 1000 });
  const tags = await tagsStore.load("c1");
  const runs = await runStore.list("c1");
  return {
    forensicTimeline: state.forensicTimeline,
    timeline: state.timeline,
    iocs: state.iocs,
    superRows: superRows.events,
    superTotal: superRows.total,
    tags: tags.map((t) => [t.targetId, t.label]),
    runs: runs.map((r) => r.id).sort(),
  };
}

// The final merge's save — the one whose state carries the bulk run's timeline note — fails once.
// Other saves during the batches go through, so the fault lands at the commit point and nowhere else.
function failTheFinalMerge(err: Error): void {
  const realSave = stateStore.save.bind(stateStore);
  let failed = false;
  vi.spyOn(stateStore, "save").mockImplementation(async (state, ...rest) => {
    const isFinalMerge = state.timeline.some((t) => /Velociraptor import .*bulk path/.test(t.description));
    if (isFinalMerge && !failed) {
      failed = true;
      throw err;
    }
    return realSave(state, ...rest);
  });
}

// The progress callback that throws on its Nth call: the last batch's call is already (60, 60), so
// the final call is told apart by count — 3 batch calls, then the driver's own final one.
function throwOnCall(n: number, err: Error) {
  let calls = 0;
  return () => {
    if (++calls === n) throw err;
  };
}

function debugThatFailsAtTheTotals(err: Error): ImportDebugRecorder {
  const real = createImportDebugRecorder();
  return {
    ...real,
    fallback: (code: string, n?: number) => {
      if (code === "bulk_path") throw err; // the run's totals, recorded after the last batch
      real.fallback(code, n);
    },
  };
}

const ROLLED_BACK_FORENSIC = (where: string, reason: string) =>
  new RegExp(`bulk FAILED ${where}: ${reason} — rolled back 1 forensic / 60 super row\\(s\\), 1 tag\\(s\\)`);

describe("batched forensic import — a failure before the commit leaves the case unchanged (#3576)", () => {
  it("a failed final merge leaves no run record behind", async () => {
    const before = await snapshot();
    const boom = new Error("final merge failed");
    failTheFinalMerge(boom);
    const err = await runImport().catch((e: unknown) => e);
    expect(err).toBe(boom);
    expect(logs.at(-1)).toMatch(
      ROLLED_BACK_FORENSIC("after the batches, in the final merge", "final merge failed"),
    );
    expect(await snapshot()).toEqual(before);
  });

  it("a failed run, then a successful retry, leaves exactly one new run record", async () => {
    const before = await snapshot();
    failTheFinalMerge(new Error("final merge failed"));
    await expect(runImport()).rejects.toThrow(/final merge failed/);
    await runImport();
    const runs = await runStore.list("c1");
    expect(runs.map((r) => r.id)).toEqual(expect.arrayContaining(before.runs));
    expect(runs).toHaveLength(before.runs.length + 1);
  });

  it.each([
    ["the final progress report", (boom: Error) => ({ onProgress: throwOnCall(4, boom) }), () => {}],
    ["the debug totals", (boom: Error) => ({ debug: debugThatFailsAtTheTotals(boom) }), () => {}],
    [
      'the "bulk done" log line',
      () => ({}),
      () => {
        logFailsOn = /bulk done/;
      },
    ],
    [
      "the tags-changed notice",
      () => ({}),
      (boom: Error) => {
        onTags = () => {
          throw boom;
        };
      },
    ],
  ])("a failure in %s rolls the run back", async (_step, extra, arm) => {
    const before = await snapshot();
    const boom = new Error("step failed");
    arm(boom);
    const err = await runImport(extra(boom)).catch((e: unknown) => e);
    expect((err as Error).message).toMatch(/step failed|log write failed/);
    expect(logs.at(-1)).toMatch(ROLLED_BACK_FORENSIC("after the batches", "(step failed|log write failed)"));
    expect(logs.at(-1)).not.toMatch(/in the final merge|at batch/);
    expect(await snapshot()).toEqual(before);
  });

  it("matched control: the same import commits its rows, tag and one complete run record", async () => {
    const before = await snapshot();
    const debug = createImportDebugRecorder();
    const progress: [number, number][] = [];
    const state = await runImport({ debug, onProgress: (d, t) => progress.push([d, t]) });
    expect(state.forensicTimeline.map((e) => e.path)).toEqual([PROMOTED_PATH]);
    const promotedId = state.forensicTimeline[0].id;
    const after = await snapshot();
    expect(after.superTotal).toBe(before.superTotal + 60);
    expect(after.tags).toEqual([...before.tags, [promotedId, "temp-script"]]);
    expect(after.runs).toEqual(expect.arrayContaining(before.runs));
    expect(after.runs).toHaveLength(before.runs.length + 1);
    const record = (await runStore.list("c1")).find((r) => !before.runs.includes(r.id))!;
    expect(record.kind).toBe("deterministic");
    expect(record.status).toBe("completed");
    expect(record.versions).toMatchObject({ schema: "import-bulk/v1" });
    expect(record.versions.rules).toMatch(/\S/);
    expect(record.configuration).toEqual({
      parameters: {
        analyzer: "velociraptor-import",
        label: LABEL,
        path: "bulk",
        mode: "forensic",
        batches: 3,
        rows: 60,
        events: 60,
        forensicKept: 1,
        superAppended: 60,
        taggerMatched: 1,
        ...(record.configuration?.parameters?.rulePack !== undefined
          ? { rulePack: record.configuration.parameters.rulePack }
          : {}),
      },
      filteringPolicy: { scope: "forensic" },
    });
    expect(record.input.selectionHash).toMatch(/^[0-9a-f]{64}$/);
    expect(Date.parse(record.startedAt)).toBeLessThanOrEqual(Date.parse(record.finishedAt));
    expect(debug.summary().counts).toMatchObject({ total: 60, kept: 1 });
    expect(progress.at(-1)).toEqual([1, 1]);
    expect(progress.at(-2)).toEqual([60, 60]);
    expect(logs.some((l) => /bulk FAILED/.test(l))).toBe(false);
    expect(logs.findIndex((l) => /bulk done/.test(l))).toBeGreaterThan(
      logs.findIndex((l) => /batch 3 rows/.test(l)),
    );
  });

  it("a failure after the commit does not undo the committed import", async () => {
    const before = await snapshot();
    // The (1, 1) report comes after the final merge saved: the rows are kept, the import succeeds.
    const state = await runImport({
      onProgress: (d, t) => {
        if (d === 1 && t === 1) throw new Error("progress after commit failed");
      },
    });
    expect(state.forensicTimeline.map((e) => e.path)).toEqual([PROMOTED_PATH]);
    const after = await snapshot();
    expect(after.superTotal).toBe(before.superTotal + 60);
    expect(after.runs).toHaveLength(before.runs.length + 1);
    expect(logs.some((l) => /bulk FAILED/.test(l))).toBe(false);
    expect(logs.some((l) => /progress after commit failed/.test(l))).toBe(true);
  });
});

describe("batched super-only import — the run record follows the commit (#3576)", () => {
  const ROLLED_BACK_SUPER =
    /bulk FAILED after the batches: step failed — rolled back 0 forensic \/ 60 super row\(s\), 1 tag\(s\)/;

  it("a failure in the final progress report rolls the run back", async () => {
    const before = await snapshot();
    await expect(runSuperOnly({ onProgress: throwOnCall(4, new Error("step failed")) })).rejects.toThrow(
      /step failed/,
    );
    expect(logs.at(-1)).toMatch(ROLLED_BACK_SUPER);
    expect(await snapshot()).toEqual(before);
  });

  it("a failure in the debug totals rolls the run back", async () => {
    const before = await snapshot();
    await expect(
      runSuperOnly({ debug: debugThatFailsAtTheTotals(new Error("step failed")) }),
    ).rejects.toThrow(/step failed/);
    expect(logs.at(-1)).toMatch(ROLLED_BACK_SUPER);
    expect(await snapshot()).toEqual(before);
  });

  it("a Cancel pressed as the last progress tick lands rolls the run back instead of committing", async () => {
    const before = await snapshot();
    const cancel = new AbortController();
    let calls = 0;
    await expect(
      runSuperOnly({
        signal: cancel.signal,
        onProgress: () => {
          if (++calls === 4) cancel.abort();
        },
      }),
    ).rejects.toMatchObject({ name: "AbortError" });
    expect(logs.at(-1)).toMatch(
      /bulk FAILED after the batches: .* — rolled back 0 forensic \/ 60 super row\(s\)/,
    );
    expect(await snapshot()).toEqual(before);
  });

  it('a "bulk done" log failure after the commit keeps the rows and still writes the run record', async () => {
    const before = await snapshot();
    logFailsOn = /bulk done/;
    const res = await runSuperOnly();
    expect(res!.superAppended).toBe(60);
    const after = await snapshot();
    expect(after.superTotal).toBe(before.superTotal + 60);
    expect(after.runs).toHaveLength(before.runs.length + 1);
    expect(logs.some((l) => /bulk FAILED/.test(l))).toBe(false);
  });

  it("matched control: the same run commits its rows, tag and one run record", async () => {
    const before = await snapshot();
    const res = await runSuperOnly();
    expect(res!.superAppended).toBe(60);
    const after = await snapshot();
    expect(after.superTotal).toBe(before.superTotal + 60);
    expect(after.tags).toHaveLength(before.tags.length + 1);
    expect(after.runs).toHaveLength(before.runs.length + 1);
    const record = (await runStore.list("c1")).find((r) => !before.runs.includes(r.id))!;
    expect(record.configuration?.parameters).toMatchObject({
      mode: "super-only",
      rows: 60,
      events: 60,
      forensicKept: 0,
      superAppended: 60,
      taggerMatched: 1,
    });
    expect(record.configuration?.filteringPolicy).toEqual({ scope: "super-only" });
  });
});
