import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { withOverCapRows } from "../../src/analysis/importOverCapScope.js";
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
import { buildBulkImportSink, TAG_CLEANUP_ATTEMPTS } from "../../src/composition/bulkImportSink.js";
import { settleForensicImport } from "../../src/routes/importSettle.js";

// The batched Velociraptor import wired to the REAL stores (#1439): sqlite state store, sqlite
// super-timeline, the tagger's ruleset and tag writer, the case gate. This is the seam the OOM went
// through, run end to end on a synthetic MFT map small enough for a test and forced onto the bulk
// path by DFIR_IMPORT_BULK_MIN_MB=0.

const IMPORTED_AT = "2026-09-20T07:00:00.000Z";
const PROMOTED_PATH = "\\\\.\\C:\\Windows\\Temp\\dropper.ps1";

// YAML single quotes keep backslashes literal: this is the one-backslash Windows path the row carries.
const RULES = `temp-ps1:
  any:
    - { field: path, contains: ['\\Windows\\Temp\\'] }
  tags: ['temp-script']
  mitre: ['T1059.001']
  severity: High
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

let dir: string;
let cases: CaseStore;
let stateStore: StateStore;
let superStore: SuperTimelineStore;
let tagsStore: TagsStore;
let taggerStore: TaggerStore;
let gateStore: ForensicGateControlStore;
let logs: string[];

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "dfir-bulk-sink-"));
  cases = new CaseStore(dir);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(cases);
  superStore = new SuperTimelineStore(cases);
  tagsStore = new TagsStore(cases, superStore);
  gateStore = new ForensicGateControlStore(cases);
  const def = join(dir, "default.yaml");
  await writeFile(def, RULES);
  taggerStore = new TaggerStore(join(dir, "user.yaml"), [def]);
  logs = [];
  delete process.env.TAGGER_AUTO;
  delete process.env.TAGGER_SCOPE;
  delete process.env.DFIR_FORENSIC_MIN_SEVERITY;
});

afterEach(async () => {
  delete process.env.TAGGER_AUTO;
  delete process.env.TAGGER_SCOPE;
  delete process.env.DFIR_FORENSIC_MIN_SEVERITY;
  await rm(dir, { recursive: true, force: true });
});

function sinkWith(env: NodeJS.ProcessEnv) {
  return buildBulkImportSink({
    stateStore,
    superTimelineStore: superStore,
    taggerStore,
    tagsStore,
    forensicGateControlStore: gateStore,
    log: (m) => logs.push(m),
    env: { ...process.env, ...env },
    tagCleanupRetryMs: 0, // #3589: no real backoff in tests
  });
}

function pipelineWith(sink: ReturnType<typeof sinkWith>) {
  return new AnalysisPipeline({
    provider: new MockProvider("mock", "{}"),
    stateStore,
    superTimelineStore: superStore,
    bulkImportSink: sink,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
}

describe("buildBulkImportSink", () => {
  it("is not wired without a super-timeline store", () => {
    expect(buildBulkImportSink({ stateStore, log: () => {} })).toBeUndefined();
  });

  it("reads the gate from the case override, then the env, then Low", async () => {
    const sink = sinkWith({})!;
    expect(await sink.forensicMinSeverity("c1")).toBe("Low");
    const withEnv = sinkWith({ DFIR_FORENSIC_MIN_SEVERITY: "High" })!;
    expect(await withEnv.forensicMinSeverity("c1")).toBe("High");
    await gateStore.set("c1", { minSeverity: "Medium" });
    expect(await withEnv.forensicMinSeverity("c1")).toBe("Medium");
  });

  it("opens no tagger when TAGGER_AUTO is off, and a real one otherwise", async () => {
    expect(await sinkWith({ TAGGER_AUTO: "false" })!.openTagger("c1", "forensic")).toBeNull();
    const tagger = await sinkWith({})!.openTagger("c1", "forensic");
    expect(tagger).not.toBeNull();
    expect(tagger!.rulesHash).toMatch(/^[0-9a-f]{64}$/);
  });
});

describe("importVelociraptor on the bulk path with real stores", () => {
  // #4384: a hunt whose row budget is spent imports Medium and above only; with every super-timeline row
  // kept, the rest goes there, and the forensic rows are the ones the budget's floor always left.
  it("keeps a spent hunt budget's low rows in the super-timeline only", async () => {
    // Low rows in the first batches, a Critical one in the last: its id must not move.
    const rows = ["low", "low", "low", "low", "critical"].map((level, n) => ({
      EventTime: new Date(Date.UTC(2026, 2, 1, 8, n)).toISOString(),
      Computer: "ACME-DC01",
      Message: `${name(n + 40)} message`,
      Level: level,
      Title: `rule ${name(n + 40)}`,
    }));
    const text = JSON.stringify({ "Windows.Custom.Sample": rows });
    const collect = async (caseId: string, superMax: string) => {
      vi.stubEnv("DFIR_SUPERTIMELINE_MAX", superMax);
      if (caseId !== "c1") await cases.createCase({ caseId, name: "n", investigator: "i", aiProvider: null });
      const sink = sinkWith({ DFIR_IMPORT_BULK_MIN_MB: "0", DFIR_IMPORT_BATCH_ROWS: "2" })!;
      const run = () =>
        pipelineWith(sink).importVelociraptor(caseId, text, {
          label: "0018_velo-flow_Windows.NTFS.MFT.json",
          idPrefix: "18",
          importedAt: IMPORTED_AT,
          velociraptor: { minSeverity: "Medium" },
        });
      await withOverCapRows(run, { belowFloor: true });
      vi.unstubAllEnvs();
      const superRows = (await superStore.query(caseId, { limit: 50 })).events;
      return { forensic: (await stateStore.load(caseId)).forensicTimeline, superRows };
    };
    const before = await collect("c1", "");
    const after = await collect("c2", "0");
    expect(before.superRows).toHaveLength(1);
    expect(after.superRows).toHaveLength(5);
    expect(before.forensic).toHaveLength(1);
    expect(after.superRows.some((e) => e.severity === "Low")).toBe(true); // graded, yet not in the forensic one
    const comparable = (rows: typeof before.forensic) => rows.map((e) => ({ ...e, importBatchId: "" }));
    expect(comparable(after.forensic)).toEqual(comparable(before.forensic));
  });

  it("keeps only tagger-promoted rows in the forensic table, everything in the super-timeline, and survives settle", async () => {
    const sink = sinkWith({ DFIR_IMPORT_BULK_MIN_MB: "0", DFIR_IMPORT_BATCH_ROWS: "25" })!;
    const pipeline = pipelineWith(sink);
    const rows = Array.from({ length: 60 }, (_, i) => mftRow(i + 1));
    rows[40] = mftRow(41, PROMOTED_PATH);
    const text = JSON.stringify({ "Windows.NTFS.MFT": rows });

    const stateBefore = await stateStore.load("c1");
    const state = await pipeline.importVelociraptor("c1", text, {
      label: "0018_velo-flow_Windows.NTFS.MFT.json",
      idPrefix: "18",
      importedAt: IMPORTED_AT,
    });

    // The forensic table holds the one row the deterministic tagger raised out of Info — and only it.
    expect(state.forensicTimeline).toHaveLength(1);
    expect(state.forensicTimeline[0].path).toBe(PROMOTED_PATH);
    expect(state.forensicTimeline[0].severity).toBe("High");
    expect(state.forensicTimeline[0].mitreTechniques).toContain("T1059.001");
    expect(state.forensicTimeline[0].id).toBe("18e41");
    // The raw record is complete.
    const superRows = await superStore.query("c1", { limit: 1000 });
    expect(superRows.total).toBe(60);
    // The tag landed keyed by event id, so it lights up in both timelines.
    const tags = await tagsStore.load("c1");
    expect(tags.some((t) => t.targetId === "18e41" && t.label === "temp-script")).toBe(true);
    // The timeline note says which path ran and what it kept.
    const note = state.timeline.at(-1)?.description ?? "";
    expect(note).toMatch(
      /bulk path: 3 batch\(es\) of 25 rows\): 60 event\(s\) from 60 row\(s\); 1 kept in the forensic timeline, 60 in the super-timeline/,
    );
    // One log line per batch, written after the batch's rows were stored.
    expect(logs.filter((l) => /batch \d+ rows/.test(l))).toHaveLength(3);
    expect(logs.find((l) => /batch 2 rows 26–50/.test(l))).toMatch(/forensic \+1, super \+25/);

    // The settle seam that every import route runs afterwards must find nothing to demote and
    // report "+1 event": the bulk path did its work in the seam's order.
    let demoteCalls = 0;
    const settled = await settleForensicImport(
      {
        stateStore,
        superTimelineStore: superStore,
        autoTagImported: async () => {},
        demoteForensicForCase: async (caseId) => {
          demoteCalls++;
          return stateStore.load(caseId);
        },
      },
      "c1",
      stateBefore,
    );
    expect(settled.timelineDiff.added).toHaveLength(1);
    expect(settled.superTimelineAddedCount).toBe(0); // dedup by id — the batches already dual-wrote
    expect(demoteCalls).toBe(1);
    expect((await stateStore.load("c1")).forensicTimeline).toHaveLength(1);
    expect((await superStore.query("c1", { limit: 1000 })).total).toBe(60);
  });

  // #1480: a JSON array cut short throws on its last row after the earlier batches landed. With
  // the real stores, the failed run must leave no forensic row, no super row and no tagger tag
  // behind — and must not touch what the case held before.
  it("a failed run leaves nothing behind in either store or the tags", async () => {
    const sink = sinkWith({ DFIR_IMPORT_BULK_MIN_MB: "0", DFIR_IMPORT_BATCH_ROWS: "10" })!;
    const pipeline = pipelineWith(sink);
    // What the case held before: one raw row and one analyst tag on it.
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
    const rows = Array.from({ length: 30 }, (_, i) => mftRow(i + 1));
    rows[5] = mftRow(6, PROMOTED_PATH); // batch 1 promotes one row and writes its tag
    const full = JSON.stringify(rows);
    const text = full.slice(0, full.length - 40);

    await expect(
      pipeline.importVelociraptor("c1", text, {
        label: "0019_velo-flow_Windows.NTFS.MFT.json",
        idPrefix: "19",
        importedAt: IMPORTED_AT,
      }),
    ).rejects.toThrow(/row 30: unterminated array element/);

    expect((await stateStore.load("c1")).forensicTimeline).toEqual([]);
    const superRows = await superStore.query("c1", { limit: 1000 });
    expect(superRows.events.map((r) => r.id)).toEqual(["old-1"]);
    const tags = await tagsStore.load("c1");
    expect(tags.map((t) => [t.targetId, t.label])).toEqual([["old-1", "key-evidence"]]);
    expect(logs.at(-1)).toMatch(
      /bulk FAILED at batch 3 \(rows 21–29\): row 30: unterminated array element — rolled back 1 forensic \/ 20 super row\(s\), 1 tag\(s\)/,
    );
    // No timeline note: the merge that writes it never ran.
    expect(
      (await stateStore.load("c1")).timeline.some((t) => /Velociraptor import/.test(t.description)),
    ).toBe(false);
  });

  // #3589: one busy moment must not leave the run's tags behind — the step is retried.
  it("a tag cleanup that fails once is retried, and the case's tags match the state before the import", async () => {
    const sink = sinkWith({ DFIR_IMPORT_BULK_MIN_MB: "0", DFIR_IMPORT_BATCH_ROWS: "10" })!;
    const pipeline = pipelineWith(sink);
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
    const before = await tagsStore.load("c1");
    const real = tagsStore.removeTaggerTagsById.bind(tagsStore);
    let calls = 0;
    tagsStore.removeTaggerTagsById = async (caseId, ids) => {
      calls += 1;
      if (calls === 1) throw new Error("database is locked");
      return real(caseId, ids);
    };
    const rows = Array.from({ length: 30 }, (_, i) => mftRow(i + 1));
    rows[5] = mftRow(6, PROMOTED_PATH);
    const full = JSON.stringify(rows);
    await expect(
      pipeline.importVelociraptor("c1", full.slice(0, full.length - 40), {
        label: "0019_velo-flow_Windows.NTFS.MFT.json",
        idPrefix: "19",
        importedAt: IMPORTED_AT,
      }),
    ).rejects.toThrow(/row 30: unterminated array element/);
    expect(await tagsStore.load("c1")).toEqual(before);
    expect(calls).toBe(2);
    expect(logs.at(-1)).toMatch(/rolled back 1 forensic \/ 20 super row\(s\), 1 tag\(s\)/);
    expect(logs.at(-1)).not.toMatch(/tag cleanup FAILED/);
  });

  it("when the tag cleanup keeps failing, the rows are still gone and the line says which tags remain", async () => {
    const sink = sinkWith({ DFIR_IMPORT_BULK_MIN_MB: "0", DFIR_IMPORT_BATCH_ROWS: "10" })!;
    const pipeline = pipelineWith(sink);
    let calls = 0;
    tagsStore.removeTaggerTagsById = async () => {
      calls += 1;
      throw new Error("tags.json locked");
    };
    const rows = Array.from({ length: 30 }, (_, i) => mftRow(i + 1));
    rows[5] = mftRow(6, PROMOTED_PATH);
    const full = JSON.stringify(rows);
    await expect(
      pipeline.importVelociraptor("c1", full.slice(0, full.length - 40), {
        label: "0019_velo-flow_Windows.NTFS.MFT.json",
        idPrefix: "19",
        importedAt: IMPORTED_AT,
      }),
    ).rejects.toThrow(/unterminated array element/);
    expect(calls).toBe(TAG_CLEANUP_ATTEMPTS);
    expect((await stateStore.load("c1")).forensicTimeline).toEqual([]);
    expect((await superStore.query("c1", { limit: 1000 })).total).toBe(0);
    const line = logs.at(-1)!;
    expect(line).toMatch(
      new RegExp(
        `rolled back 1 forensic / 20 super row\\(s\\); tag cleanup FAILED after ${TAG_CLEANUP_ATTEMPTS} attempt\\(s\\): tags.json locked — this run's tagger tags may remain, possibly on events kept from earlier imports`,
      ),
    );
    // A super-only re-import can reuse stable event ids, so a leftover tag is not called harmless.
    expect(line).not.toMatch(/point at no event/);
    // The advice is scoped to the run: Clear tagger tags is named only with its case-wide warning.
    expect(line).not.toMatch(/Clear tagger tags removes them/);
    expect(line).toMatch(/Clear tagger tags would also remove earlier imports' tagger tags/);
    expect((await tagsStore.load("c1")).map((t) => t.targetId)).toEqual(["19e6"]);
  });

  it("stays on the whole-file path under the threshold", async () => {
    const sink = sinkWith({ DFIR_IMPORT_BULK_MIN_MB: "1" })!; // 1 MB; the fixture is a few KB
    const pipeline = pipelineWith(sink);
    const rows = Array.from({ length: 10 }, (_, i) => mftRow(i + 1));
    await pipeline.importVelociraptor("c1", JSON.stringify({ "Windows.NTFS.MFT": rows }), {
      label: "0001_small.json",
      idPrefix: "1",
      importedAt: IMPORTED_AT,
    });
    expect(logs.some((l) => l.includes("bulk path"))).toBe(false);
    // Whole-file behaviour: every row is merged into the forensic timeline for settle to demote later.
    expect((await stateStore.load("c1")).forensicTimeline).toHaveLength(10);
  });
});

// #3760: a THOR self-scan row collected through Velociraptor carries the collector origin on the
// bulk path too, so a rule naming the collector's own tool cannot lift it into the forensic table —
// while the same rule still lifts an unmarked sample-corpus row. Synthetic data.
describe("importVelociraptor bulk path: THOR self-scan rows (#3760)", () => {
  it("holds a Tools-tree THOR row at Info and still raises a corpus row", async () => {
    await writeFile(
      join(dir, "user.yaml"),
      `thor-tool:
  any:
    - { field: description, contains: ['thor64.exe'] }
  tags: ['hacktool']
  severity: High
`,
    );
    const sink = sinkWith({ DFIR_IMPORT_BULK_MIN_MB: "0", DFIR_IMPORT_BATCH_ROWS: "25" })!;
    const pipeline = pipelineWith(sink);
    const thor = (file: string) => ({
      Line: JSON.stringify({
        time: "2026-06-03T09:43:07Z",
        hostname: "WS01",
        scanid: "S-1",
        level: "Alert",
        module: "Filescan",
        message: "Malicious file found",
        file,
      }),
      Fqdn: "WS01",
    });
    const text = JSON.stringify({
      "Generic.Scanner.ThorZIP": [
        thor("C:\\Program Files\\Velociraptor\\Tools\\tmp4711\\thor64.exe"),
        thor("C:\\Users\\a\\Downloads\\EVTX-ATTACK-SAMPLES\\x\\thor64.exe"),
      ],
    });
    const state = await pipeline.importVelociraptor("c1", text, {
      label: "0019_velo-flow_Generic.Scanner.ThorZIP.json",
      idPrefix: "19",
      importedAt: IMPORTED_AT,
    });
    const raised = state.forensicTimeline.filter((e) => e.severity === "High");
    expect(raised.map((e) => e.path)).toEqual([
      "C:\\Users\\a\\Downloads\\EVTX-ATTACK-SAMPLES\\x\\thor64.exe",
    ]);
    // The collector's own row is in the raw record, Info and marked; it never reached the forensic table.
    const superRows = (await superStore.query("c1", { limit: 10 })).events;
    const own = superRows.find((e) => e.path?.includes("\\Velociraptor\\Tools\\"));
    expect(own?.severity).toBe("Info");
    expect(own?.origin).toBe("collector");
    expect(state.forensicTimeline.some((e) => e.path === own?.path)).toBe(false);
  });
});
