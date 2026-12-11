import { describe, it, expect, afterEach, vi } from "vitest";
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
import { runVelociraptorBulk, type BulkImportSink } from "../../src/analysis/ingest/velociraptorBulk.js";

// #3582: a rolled-back batched import leaves no tagger tags behind — not on an event past a hunt
// artifact's row budget (never appended), and not on the run's own rows the super cap evicted during
// the run. The rollback finds the run's tags through what the run's tagger wrote, never through the
// rows it deleted, so a tag that existed before the run stays whatever row the run touched.

const IMPORTED_AT = "2026-09-20T07:00:00.000Z";
const LABEL = "0021_velo-flow_Windows.NTFS.MFT.json";
const SUPER_PREFIX = "F.ABC-Windows.NTFS.MFT";
const TEMP_PATH = "\\\\.\\C:\\Windows\\Temp\\dropper.ps1";
const RAISING_RULE = `temp-ps1:
  any:
    - { field: path, contains: ['\\Windows\\Temp\\'] }
  tags: ['temp-script']
  mitre: ['T1059.001']
  severity: High
`;
// Tag-only: the event stays Info, so the forensic timeline never holds it — only the super-timeline.
const TAG_ONLY_RULE = `temp-ps1:
  any:
    - { field: path, contains: ['\\Windows\\Temp\\'] }
  tags: ['temp-script']
`;
const SECOND_RULE = `temp-dropper:
  any:
    - { field: path, contains: ['dropper'] }
  tags: ['dropper-name']
`;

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

/** 60 rows (batches of 25), the row at 1-based position `tagged` under \Windows\Temp\. */
function input(tagged: number): string {
  const rows = Array.from({ length: 60 }, (_, i) => mftRow(i + 1));
  rows[tagged - 1] = mftRow(tagged, TEMP_PATH);
  return JSON.stringify({ "Windows.NTFS.MFT": rows });
}

interface Fixture {
  dir: string;
  stateStore: StateStore;
  superStore: SuperTimelineStore;
  tagsStore: TagsStore;
  sink: BulkImportSink;
  pipeline: AnalysisPipeline;
  logs: string[];
  onTagsCalls: { n: number };
  rulesFile: string;
}

let fx: Fixture | null = null;

async function setup(rules: string, superMax?: number): Promise<Fixture> {
  const dir = await mkdtemp(join(tmpdir(), "dfir-bulk-tagledger-"));
  const cases = new CaseStore(dir);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const superStore =
    superMax === undefined ? new SuperTimelineStore(cases) : new SuperTimelineStore(cases, superMax);
  const tagsStore = new TagsStore(cases, superStore);
  const rulesFile = join(dir, "default.yaml");
  await writeFile(rulesFile, rules);
  const logs: string[] = [];
  const onTagsCalls = { n: 0 };
  delete process.env.TAGGER_AUTO;
  delete process.env.TAGGER_SCOPE;
  delete process.env.DFIR_FORENSIC_MIN_SEVERITY;
  const sink = buildBulkImportSink({
    stateStore,
    superTimelineStore: superStore,
    taggerStore: new TaggerStore(join(dir, "user.yaml"), [rulesFile]),
    tagsStore,
    forensicGateControlStore: new ForensicGateControlStore(cases),
    onTags: () => void onTagsCalls.n++,
    log: (m) => void logs.push(m),
    env: { ...process.env, DFIR_IMPORT_BULK_MIN_MB: "0", DFIR_IMPORT_BATCH_ROWS: "25" },
  })!;
  const pipeline = new AnalysisPipeline({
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
  fx = { dir, stateStore, superStore, tagsStore, sink, pipeline, logs, onTagsCalls, rulesFile };
  return fx;
}

afterEach(async () => {
  vi.restoreAllMocks();
  if (fx) await rm(fx.dir, { recursive: true, force: true });
  fx = null;
});

function superOnly(
  f: Fixture,
  tagged: number,
  opts: { superMaxEvents?: number; onProgress?: () => void } = {},
) {
  return runVelociraptorBulk(
    f.sink,
    "c1",
    input(tagged),
    {
      label: LABEL,
      idPrefix: SUPER_PREFIX,
      importedAt: IMPORTED_AT,
      velociraptor: { artifact: "Windows.NTFS.MFT" },
      ...opts,
    },
    "super-only",
  );
}

/** Tags compared whole, in list order — every field, id and createdAt included. */
async function snapshot(f: Fixture) {
  const state = await f.stateStore.load("c1");
  const superRows = await f.superStore.query("c1", { limit: 1000 });
  return {
    forensicTimeline: state.forensicTimeline,
    superRows: superRows.events.map((e) => e.id),
    tags: await f.tagsStore.load("c1"),
  };
}

const taggerTagsOn = async (f: Fixture, id: string) =>
  (await f.tagsStore.load("c1")).filter((t) => t.targetId === id && t.author.startsWith("tagger:"));

// The driver's final progress call: 3 batch calls (rows 25, 50, 60), then its own (60, 60).
function throwOnCall(n: number, err: Error) {
  let calls = 0;
  return () => {
    if (++calls === n) throw err;
  };
}

describe("super-only run past its row budget (#3582)", () => {
  it("control: a successful run tags the row past the budget, exactly as before", async () => {
    const f = await setup(RAISING_RULE);
    const res = await superOnly(f, 50, { superMaxEvents: 40 });
    expect(res?.superAppended).toBe(40);
    const snap = await snapshot(f);
    expect(snap.superRows).not.toContain(`${SUPER_PREFIX}-e50`);
    expect((await taggerTagsOn(f, `${SUPER_PREFIX}-e50`)).map((t) => t.label)).toEqual(["temp-script"]);
  });

  it("a failure after the batches removes the tag on the row it never appended", async () => {
    const f = await setup(RAISING_RULE);
    const before = await snapshot(f);
    const boom = new Error("step failed");
    await expect(superOnly(f, 50, { superMaxEvents: 40, onProgress: throwOnCall(4, boom) })).rejects.toBe(
      boom,
    );
    expect(f.logs.at(-1)).toMatch(
      /bulk FAILED after the batches: step failed — rolled back 0 forensic \/ 40 super row\(s\), 1 tag\(s\)/,
    );
    expect(await snapshot(f)).toEqual(before);
    expect(f.onTagsCalls.n).toBe(1); // the rollback's own notice: the run never committed
  });

  it("a later batch failing removes it too", async () => {
    const f = await setup(RAISING_RULE);
    const before = await snapshot(f);
    const boom = new Error("batch failed");
    await expect(superOnly(f, 50, { superMaxEvents: 40, onProgress: throwOnCall(3, boom) })).rejects.toBe(
      boom,
    );
    expect(f.logs.at(-1)).toMatch(/bulk FAILED at batch \d+ .*: batch failed — rolled back .*1 tag\(s\)/);
    expect(await snapshot(f)).toEqual(before);
  });

  it("a zero budget — no row appended at all — still leaves no tag", async () => {
    const f = await setup(RAISING_RULE);
    const before = await snapshot(f);
    const boom = new Error("step failed");
    await expect(superOnly(f, 50, { superMaxEvents: 0, onProgress: throwOnCall(4, boom) })).rejects.toBe(
      boom,
    );
    expect(await snapshot(f)).toEqual(before);
  });
});

describe("the run's own rows the super cap evicted during the run (#3582)", () => {
  it("control: a successful run keeps the tag on its evicted row, exactly as before", async () => {
    const f = await setup(RAISING_RULE, 20);
    await superOnly(f, 3);
    expect((await snapshot(f)).superRows).not.toContain(`${SUPER_PREFIX}-e3`);
    expect((await taggerTagsOn(f, `${SUPER_PREFIX}-e3`)).map((t) => t.label)).toEqual(["temp-script"]);
  });

  it("super-only: a failure after the batches removes the tag on the evicted row", async () => {
    const f = await setup(RAISING_RULE, 20);
    const before = await snapshot(f);
    const boom = new Error("step failed");
    await expect(superOnly(f, 3, { onProgress: throwOnCall(4, boom) })).rejects.toBe(boom);
    expect(f.logs.at(-1)).toMatch(/1 tag\(s\)/);
    expect(await snapshot(f)).toEqual(before);
  });

  it("forensic: a failed final merge removes the tag on a row neither timeline still holds", async () => {
    const f = await setup(TAG_ONLY_RULE, 20);
    const run = () =>
      f.pipeline.importVelociraptor("c1", input(3), {
        label: LABEL,
        idPrefix: "21",
        importedAt: IMPORTED_AT,
      });
    // Precondition, on a throwaway case of the same shape: the tagged row is in neither timeline.
    const probe = await setup(TAG_ONLY_RULE, 20);
    await probe.pipeline.importVelociraptor("c1", input(3), {
      label: LABEL,
      idPrefix: "21",
      importedAt: IMPORTED_AT,
    });
    const probeSnap = await snapshot(probe);
    expect(probeSnap.superRows).not.toContain("21e3");
    expect(probeSnap.forensicTimeline.map((e) => e.id)).not.toContain("21e3");
    expect((await taggerTagsOn(probe, "21e3")).map((t) => t.label)).toEqual(["temp-script"]);
    await rm(probe.dir, { recursive: true, force: true });
    fx = f;

    const before = await snapshot(f);
    const boom = new Error("final merge failed");
    const realSave = f.stateStore.save.bind(f.stateStore);
    vi.spyOn(f.stateStore, "save").mockImplementation(async (state, ...rest) => {
      if (state.timeline.some((t) => /Velociraptor import .*bulk path/.test(t.description))) throw boom;
      return realSave(state, ...rest);
    });
    await expect(run()).rejects.toBe(boom);
    expect(f.logs.at(-1)).toMatch(/in the final merge: final merge failed — rolled back .*1 tag\(s\)/);
    expect(await snapshot(f)).toEqual(before);
  });
});

describe("tags that existed before the run stay (#3582)", () => {
  it("an earlier run's tag on a row the failed re-run inserts is kept; the re-run's new tag goes", async () => {
    const f = await setup(RAISING_RULE);
    await superOnly(f, 50, { superMaxEvents: 40 }); // committed: tags e50, does not append it
    await writeFile(f.rulesFile, RAISING_RULE + SECOND_RULE); // a rule the re-run adds a tag with
    const before = await snapshot(f);
    expect((await taggerTagsOn(f, `${SUPER_PREFIX}-e50`)).map((t) => t.label)).toEqual(["temp-script"]);
    const boom = new Error("step failed");
    await expect(superOnly(f, 50, { superMaxEvents: 100, onProgress: throwOnCall(4, boom) })).rejects.toBe(
      boom,
    );
    // The re-run inserted e50 and wrote a dropper-name tag on it; both went, the earlier tag stays.
    expect(f.logs.at(-1)).toMatch(/rolled back 0 forensic \/ \d+ super row\(s\), 1 tag\(s\)/);
    expect(await snapshot(f)).toEqual(before);
  });
});

describe("a tag insert whose reply is lost (#3582)", () => {
  it("tags that committed before the reply was lost are still removed", async () => {
    const f = await setup(RAISING_RULE);
    const before = await snapshot(f);
    const realAddMany = f.tagsStore.addMany.bind(f.tagsStore);
    const lost = new Error("worker reply lost");
    vi.spyOn(f.tagsStore, "addMany").mockImplementation(async (...args) => {
      const created = await realAddMany(...args);
      if (created.length) throw lost; // the insert committed; the caller never hears back
      return created;
    });
    await expect(superOnly(f, 50, { superMaxEvents: 40 })).rejects.toBe(lost);
    expect(f.logs.at(-1)).toMatch(/bulk FAILED at batch 2 .*: worker reply lost — rolled back .*1 tag\(s\)/);
    expect(await snapshot(f)).toEqual(before);
  });
});
