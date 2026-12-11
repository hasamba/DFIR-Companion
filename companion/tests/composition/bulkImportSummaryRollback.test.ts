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
import { MockProvider } from "../../src/providers/provider.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { buildBulkImportSink } from "../../src/composition/bulkImportSink.js";
import { deltaSchema } from "../../src/analysis/responseSchema.js";

// #3574: the batched forensic import builds and validates its summary record (IOCs, host renames,
// timeline note) after its batches have written rows to both timelines. A validation failure there
// must roll the run back like any other failed import (#1480, #2816): the case is left unchanged.

const IMPORTED_AT = "2026-09-20T07:00:00.000Z";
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
let logs: string[];
let pipeline: AnalysisPipeline;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-bulk-summary-"));
  const cases = new CaseStore(dir);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  superStore = new SuperTimelineStore(cases);
  tagsStore = new TagsStore(cases, superStore);
  const def = join(dir, "default.yaml");
  await writeFile(def, RULES);
  logs = [];
  delete process.env.TAGGER_AUTO;
  delete process.env.TAGGER_SCOPE;
  delete process.env.DFIR_FORENSIC_MIN_SEVERITY;
  const sink = buildBulkImportSink({
    stateStore,
    superTimelineStore: superStore,
    taggerStore: new TaggerStore(join(dir, "user.yaml"), [def]),
    tagsStore,
    forensicGateControlStore: new ForensicGateControlStore(cases),
    log: (m) => logs.push(m),
    env: { ...process.env, DFIR_IMPORT_BULK_MIN_MB: "0", DFIR_IMPORT_BATCH_ROWS: "25" },
  })!;
  pipeline = new AnalysisPipeline({
    provider: new MockProvider("mock", "{}"),
    stateStore,
    superTimelineStore: superStore,
    bulkImportSink: sink,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  // What the case held before: one raw row and an analyst tag on it.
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

function runImport() {
  return pipeline.importVelociraptor("c1", importInput(), {
    label: "0021_velo-flow_Windows.NTFS.MFT.json",
    idPrefix: "21",
    importedAt: IMPORTED_AT,
  });
}

async function snapshot() {
  const state = await stateStore.load("c1");
  const superRows = await superStore.query("c1", { limit: 1000 });
  const tags = await tagsStore.load("c1");
  return {
    forensicTimeline: state.forensicTimeline,
    timeline: state.timeline,
    iocs: state.iocs,
    superRows: superRows.events,
    superTotal: superRows.total,
    tags: tags.map((t) => [t.targetId, t.label]),
  };
}

describe("importVelociraptorBulk — a summary record that fails validation rolls back (#3574)", () => {
  it("leaves both timelines, the super-timeline and the tags as they were before the import", async () => {
    const before = await snapshot();
    const boom = new Error("summary record failed validation");
    const realParse = deltaSchema.parse.bind(deltaSchema);
    const spy = vi.spyOn(deltaSchema, "parse").mockImplementation((value) => {
      const note = (value as { timelineNote?: string } | null)?.timelineNote ?? "";
      if (!/bulk path/.test(note)) return realParse(value);
      throw boom;
    });

    const err = await runImport().catch((e: unknown) => e);
    expect(err).toBe(boom);
    expect(spy).toHaveBeenCalled();
    // The run did write before the record was built: the rollback line names what it removed.
    expect(logs.at(-1)).toMatch(
      /bulk FAILED after the batches, in the final merge: summary record failed validation — rolled back 1 forensic \/ 60 super row\(s\), 1 tag\(s\)/,
    );
    expect(await snapshot()).toEqual(before);
  });

  it("matched control: the same import without the fault keeps its rows, tag and note", async () => {
    const before = await snapshot();
    const state = await runImport();
    expect(state.forensicTimeline.map((e) => e.path)).toEqual([PROMOTED_PATH]);
    const promotedId = state.forensicTimeline[0].id;
    expect(state.timeline.some((t) => /Velociraptor import .*bulk path/.test(t.description))).toBe(true);
    const after = await snapshot();
    expect(after.superTotal).toBe(before.superTotal + 60);
    expect(after.tags).toEqual([...before.tags, [promotedId, "temp-script"]]);
    expect(logs.some((l) => /bulk FAILED/.test(l))).toBe(false);
  });
});
