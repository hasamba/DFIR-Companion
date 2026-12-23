import { cutAtLimitFromDebug } from "../../src/analysis/importMeta.js";
import { createImportDebugRecorder } from "../../src/analysis/importDebug.js";
import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { mergeDelta } from "../../src/analysis/stateMerge.js";
import { SuperTimelineStore, type SuperEviction } from "../../src/analysis/superTimelineStore.js";
import { buildBulkImportSink } from "../../src/composition/bulkImportSink.js";
import type { ImportContext } from "../../src/analysis/ingest/importContext.js";
import type { ForensicEvent, Severity } from "../../src/analysis/stateTypes.js";
import {
  bulkPathApplies,
  importVelociraptorBulk,
  readBulkBatchRows,
  readBulkMinBytes,
  runVelociraptorBulk,
  type BulkImportSink,
  type BulkRollbackSummary,
  type BulkRunHandle,
  type BulkRunSummary,
} from "../../src/analysis/ingest/velociraptorBulk.js";

const NO_EVICTION = { count: 0, setAside: 0, from: "", to: "" };

// The batched Velociraptor driver (#1439). Every fixture is synthetic; the sink is in memory so the
// assertions are about the driver's contract — what it writes where, in what order, and what it
// says about it — not about sqlite.

const IMPORTED_AT = "2026-09-20T07:00:00.000Z";
const PROMOTED_PATH = "\\\\.\\C:\\Windows\\Temp\\dropper.ps1";

// Letters only: the MFT agg key folds digits, so "file1" and "file2" would collapse into one group.
function name(n: number): string {
  return n.toString(26).replace(/[0-9]/g, (d) => "qrstuvwxyz"[Number(d)]); // base 26 uses a–p
}

// One $MFT entry with ONE distinct MACB time and a distinct path → exactly one Info event per row.
function mftRow(n: number, path = `\\\\.\\C:\\Users\\u\\${name(n)}.txt`) {
  const t = new Date(Date.UTC(2026, 0, 1, 0, 0, n % 60000)).toISOString();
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

function mftEvent(id: string): ForensicEvent {
  return {
    id,
    timestamp: "2026-01-01T00:00:00.000Z",
    description: `row ${id}`,
    severity: "Info",
    sources: ["Velociraptor"],
  } as ForensicEvent;
}

function artifactMap(rows: object[]): string {
  return JSON.stringify({ "Windows.NTFS.MFT": rows });
}

interface MemorySink extends BulkImportSink {
  forensic: ForensicEvent[];
  superRows: ForensicEvent[];
  logs: string[];
  runs: BulkRunSummary[];
  taggerOpened: number;
  rollbacks: BulkRunHandle[];
  /** The hold each super append was given (#2816), and how often the run's commit pass ran. */
  holds: (number | undefined)[];
  commits: number;
}

// `promote` names the paths the stub tagger raises to High — the deterministic content tagger's
// job, stood in for by a predicate so the test does not depend on the shipped ruleset.
function memorySink(
  opts: {
    batchRows?: number;
    minBytes?: number;
    gate?: Severity;
    promote?: (e: ForensicEvent) => boolean;
    taggerOff?: boolean;
  } = {},
): MemorySink {
  let seq = 0;
  const seqOf = new WeakMap<ForensicEvent, number>();
  const sink: MemorySink = {
    minBytes: opts.minBytes ?? 0,
    batchRows: opts.batchRows ?? 5000,
    forensic: [],
    superRows: [],
    logs: [],
    runs: [],
    taggerOpened: 0,
    rollbacks: [],
    holds: [],
    commits: 0,
    // The fence is an append sequence number; a rollback keeps every row at or below it and every
    // row above it that another run stamped — the worker op's contract (#1480), in memory.
    async beginRun() {
      return seq;
    },
    async rollback(_caseId, run) {
      sink.rollbacks.push(run);
      const forensicBefore = sink.forensic.length;
      const superBefore = sink.superRows.length;
      const keep = (e: ForensicEvent) =>
        (seqOf.get(e) ?? 0) <= run.fence || e.importBatchId !== run.importBatchId;
      if (run.mode === "forensic") sink.forensic = sink.forensic.filter(keep);
      sink.superRows = sink.superRows.filter(keep);
      return {
        forensic: forensicBefore - sink.forensic.length,
        super: superBefore - sink.superRows.length,
        tags: 0,
      } satisfies BulkRollbackSummary;
    },
    async appendForensic(_caseId, events) {
      for (const e of events) seqOf.set(e, ++seq);
      sink.forensic.push(...events);
      return events.length;
    },
    async appendSuper(_caseId, events, holdRowId) {
      sink.holds.push(holdRowId);
      const seen = new Set(sink.superRows.map((e) => e.id));
      const fresh = events.filter((e) => !seen.has(e.id));
      for (const e of fresh) seqOf.set(e, ++seq);
      sink.superRows.push(...fresh);
      return { retained: fresh.length, evicted: NO_EVICTION };
    },
    async commitSuperCap() {
      sink.commits++;
      return NO_EVICTION;
    },
    async openTagger() {
      sink.taggerOpened++;
      if (opts.taggerOff) return null;
      return {
        rulesHash: "stub",
        async apply(_caseId, events) {
          let matched = 0;
          const out = events.map((e) => {
            if (opts.promote?.(e)) {
              matched++;
              return {
                ...e,
                severity: "High" as const,
                mitreTechniques: [...e.mitreTechniques, "T1059.001"],
              };
            }
            return e;
          });
          return { events: out, matched };
        },
      };
    },
    async forensicMinSeverity() {
      return opts.gate ?? "Low";
    },
    log(msg) {
      sink.logs.push(msg);
    },
    async recordRun(_caseId, summary) {
      sink.runs.push(summary);
    },
  };
  return sink;
}

async function contextWithStore() {
  const root = await mkdtemp(join(tmpdir(), "dfir-bulk-"));
  const caseStore = new CaseStore(root);
  await caseStore.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  const stateStore = new StateStore(caseStore);
  const ctx: ImportContext = {
    opts: { stateStore },
    withStateLock: (_caseId, fn) => fn(),
    mergeWithAliases: async (state, delta, c) => mergeDelta(state, delta, c),
  };
  return { ctx, stateStore };
}

const baseOpts = (label = "0018_velo-flow_Windows.NTFS.MFT.json") => ({
  label,
  idPrefix: "18",
  importedAt: IMPORTED_AT,
});

describe("runVelociraptorBulk — a cancel rolls back its own rows (#2425)", () => {
  it("a cancel after a batch landed stops before the next one, and the run's rows are gone", async () => {
    const sink = memorySink({ batchRows: 10, gate: "Info" });
    const cancel = new AbortController();
    const rows = Array.from({ length: 30 }, (_, i) => mftRow(i + 1));
    await expect(
      runVelociraptorBulk(
        sink,
        "c1",
        artifactMap(rows),
        // The analyst presses Cancel as the first batch reports its progress.
        { ...baseOpts(), signal: cancel.signal, onProgress: () => cancel.abort() },
        "forensic",
      ),
    ).rejects.toMatchObject({ name: "AbortError" });
    expect(sink.rollbacks).toHaveLength(1);
    expect(sink.forensic).toEqual([]);
    expect(sink.superRows).toEqual([]);
    expect(sink.runs).toEqual([]);
  });
});

describe("runVelociraptorBulk — forensic mode", () => {
  it("writes per batch: tagged rows to the forensic table, every row to the super-timeline, one log line each", async () => {
    const rows = Array.from({ length: 12_000 }, (_, i) => mftRow(i + 1));
    rows[7_777] = mftRow(7_778, PROMOTED_PATH); // one promotable row deep in batch 2
    const sink = memorySink({
      batchRows: 5000,
      promote: (e) => (e.path ?? "").endsWith("dropper.ps1"),
    });
    const progress: [number, number][] = [];
    const res = await runVelociraptorBulk(
      sink,
      "c1",
      artifactMap(rows),
      { ...baseOpts(), onProgress: (d, t) => progress.push([d, t]) },
      "forensic",
    );
    expect(res).not.toBeNull();
    expect(res!.rows).toBe(12_000);
    expect(res!.batches).toBe(3);
    expect(res!.events).toBe(12_000);
    // Every row is Info telemetry except the one the tagger raised → forensic holds exactly that one.
    expect(sink.forensic).toHaveLength(1);
    expect(sink.forensic[0].severity).toBe("High");
    expect(sink.forensic[0].path).toBe(PROMOTED_PATH);
    expect(sink.forensic[0].mitreTechniques).toContain("T1059.001");
    expect(res!.forensicKept).toBe(1);
    // The dual-write is complete: every event reached the raw record.
    expect(sink.superRows).toHaveLength(12_000);
    expect(res!.superAppended).toBe(12_000);
    // Ids continue across batches with no gaps, in the whole-file driver's shape.
    expect(sink.superRows[0].id).toBe("18e1");
    expect(sink.superRows[11_999].id).toBe("18e12000");
    // Each row carries the import stamp the settle seam would have added.
    expect(sink.superRows[0].importedAt).toBe(IMPORTED_AT);
    expect(sink.superRows[0].importBatchId).toBe(sink.superRows[11_999].importBatchId);
    expect(sink.superRows[0].sourceScreenshots).toEqual([baseOpts().label]);
    // One INFO line per batch, after the write, with the counts — the user's explicit ask.
    const batchLines = sink.logs.filter((l) => /batch \d+ rows/.test(l));
    expect(batchLines).toHaveLength(3);
    expect(batchLines[0]).toMatch(
      /batch 1 rows 1–5000 → 5000 event\(s\); forensic \+0, super \+5000 \(\d+ ms, rss \d+ MB\)/,
    );
    expect(batchLines[1]).toMatch(/batch 2 rows 5001–10000 → 5000 event\(s\); forensic \+1, super \+5000/);
    expect(batchLines[2]).toMatch(/batch 3 rows 10001–12000 → 2000 event\(s\); forensic \+0, super \+2000/);
    expect(sink.logs[0]).toMatch(/bulk path \(forensic\), \d+ MB, artifact-map, batches of 5000 rows/);
    expect(sink.logs[sink.logs.length - 1]).toMatch(
      /bulk done — 12000 row\(s\) → 12000 event\(s\) in 3 batch\(es\); forensic \+1, super \+12000, tagger matched 1/,
    );
    // Progress is monotone in rows done and ends at (rows, rows).
    for (let i = 1; i < progress.length; i++)
      expect(progress[i][0]).toBeGreaterThanOrEqual(progress[i - 1][0]);
    expect(progress[progress.length - 1]).toEqual([12_000, 12_000]);
    // The tagger ruleset is loaded once per import, not once per batch.
    expect(sink.taggerOpened).toBe(1);
    // One run record for the whole import, not one per event id — handed to the caller, which writes
    // it only once its final merge has committed (#3576).
    expect(sink.runs).toEqual([]);
    expect(res!.record).toMatchObject({
      path: "bulk",
      mode: "forensic",
      rows: 12_000,
      batches: 3,
      tagged: 1,
      rulesHash: "stub",
    });
  });

  it("respects the forensic event cap across batches and reports what it dropped", async () => {
    // Every row is High (the stub promotes all) so the cap is what limits the forensic table.
    const rows = Array.from({ length: 30 }, (_, i) => mftRow(i + 1));
    const sink = memorySink({ batchRows: 10, promote: () => true });
    const debug = createImportDebugRecorder();
    const res = await runVelociraptorBulk(
      sink,
      "c1",
      artifactMap(rows),
      { ...baseOpts(), velociraptor: { maxEvents: 15, debug } },
      "forensic",
    );
    expect(sink.forensic).toHaveLength(15);
    expect(sink.forensic.map((e) => e.id)).toEqual(Array.from({ length: 15 }, (_, i) => `18e${i + 1}`));
    expect(res!.dropped).toBe(15);
    expect(debug.summary().omitted.over_event_cap).toBe(15);
    expect(cutAtLimitFromDebug(debug)).toBeUndefined(); // searchable, so not missing from both
    expect(sink.superRows).toHaveLength(30); // the raw record keeps every row regardless
    expect(sink.logs[sink.logs.length - 1]).toMatch(/15 graded row\(s\) over the event cap/);
  });

  it("honours the analyst floor and the case gate", async () => {
    const rows = Array.from({ length: 20 }, (_, i) => mftRow(i + 1));
    // Gate Medium: the stub raises to High, so with no floor everything promoted is kept…
    let sink = memorySink({
      batchRows: 10,
      gate: "Medium",
      promote: (e) => (e.path ?? "").endsWith(`${name(3)}.txt`),
    });
    await runVelociraptorBulk(sink, "c1", artifactMap(rows), baseOpts(), "forensic");
    expect(sink.forensic.map((e) => e.path)).toEqual([`\\\\.\\C:\\Users\\u\\${name(3)}.txt`]);
    // …the analyst import floor is gate-aware exactly as on the whole-file path: an all-Info batch has
    // nothing to discriminate on, so it imports whole…
    sink = memorySink({ batchRows: 10, gate: "Low", promote: () => true });
    let res = await runVelociraptorBulk(
      sink,
      "c1",
      artifactMap(rows),
      { ...baseOpts(), minSeverity: "Medium" },
      "forensic",
    );
    expect(res!.events).toBe(20);
    // …while the parser-level floor is a hard cut that drops Info before anything is written.
    sink = memorySink({ batchRows: 10, gate: "Low", promote: () => true });
    res = await runVelociraptorBulk(
      sink,
      "c1",
      artifactMap(rows),
      { ...baseOpts(), velociraptor: { minSeverity: "Low" } },
      "forensic",
    );
    expect(res!.events).toBe(0);
    expect(sink.forensic).toHaveLength(0);
    expect(sink.superRows).toHaveLength(0);
  });

  it("with the automatic tagger off, Info rows go to the super-timeline only", async () => {
    const rows = Array.from({ length: 5 }, (_, i) => mftRow(i + 1, PROMOTED_PATH));
    const sink = memorySink({ taggerOff: true, gate: "Low" });
    const res = await runVelociraptorBulk(sink, "c1", artifactMap(rows), baseOpts(), "forensic");
    expect(sink.forensic).toHaveLength(0);
    expect(sink.superRows.length).toBeGreaterThan(0);
    expect(res!.forensicKept).toBe(0);
    expect(res!.record.rulesHash).toBeNull();
  });

  it("returns null for a shape the row reader cannot stream", async () => {
    const sink = memorySink();
    expect(await runVelociraptorBulk(sink, "c1", "Name,Value\na,1\n", baseOpts(), "forensic")).toBeNull();
    expect(sink.logs).toHaveLength(0);
  });
});

describe("runVelociraptorBulk — super-only mode", () => {
  it("never touches the forensic table, uses the stable idBase id shape, and still tags", async () => {
    const rows = Array.from({ length: 7 }, (_, i) => mftRow(i + 1, i === 3 ? PROMOTED_PATH : undefined));
    const sink = memorySink({ batchRows: 3, promote: (e) => (e.path ?? "").endsWith("dropper.ps1") });
    const res = await runVelociraptorBulk(
      sink,
      "c1",
      artifactMap(rows),
      { ...baseOpts(), idPrefix: "F.ABC-Windows.NTFS.MFT" },
      "super-only",
    );
    expect(sink.forensic).toHaveLength(0);
    expect(sink.superRows).toHaveLength(7);
    expect(sink.superRows[0].id).toBe("F.ABC-Windows.NTFS.MFT-e1");
    expect(res!.batches).toBe(3);
    expect(res!.batches).toBe(3);
    expect(sink.runs[0].tagged).toBe(1);
    expect(sink.logs.filter((l) => /batch \d+ rows/.test(l))).toHaveLength(3);
    // A re-import of the same flow dedups by id on the store: the sink saw no new rows.
    const again = await runVelociraptorBulk(
      sink,
      "c1",
      artifactMap(rows),
      { ...baseOpts(), idPrefix: "F.ABC-Windows.NTFS.MFT" },
      "super-only",
    );
    expect(again!.superAppended).toBe(0);
    expect(sink.superRows).toHaveLength(7);
  });

  // #1982 — a super-only hunt shares DFIR_SUPERTIMELINE_MAX across its artifacts. The bulk driver
  // had no super limit at all, so a big MFT on this path took the whole cap whatever its share was.
  it("stops appending to the super-timeline at the artifact's share, across batches", async () => {
    const rows = Array.from({ length: 10 }, (_, i) => mftRow(i + 1));
    const sink = memorySink({ batchRows: 3 });
    const res = await runVelociraptorBulk(
      sink,
      "c1",
      artifactMap(rows),
      { ...baseOpts(), idPrefix: "F.ABC-Windows.NTFS.MFT", superMaxEvents: 4 },
      "super-only",
    );
    expect(sink.superRows).toHaveLength(4);
    expect(sink.superRows.map((e) => e.id)).toEqual([1, 2, 3, 4].map((n) => `F.ABC-Windows.NTFS.MFT-e${n}`));
    expect(res!.superAppended).toBe(4);
    expect(res!.rows).toBe(10); // every row was still read
    expect(sink.forensic).toHaveLength(0);
  });

  it("a share of zero appends nothing", async () => {
    const sink = memorySink({ batchRows: 3 });
    await runVelociraptorBulk(
      sink,
      "c1",
      artifactMap([mftRow(1), mftRow(2)]),
      { ...baseOpts(), idPrefix: "F.ABC-Windows.NTFS.MFT", superMaxEvents: 0 },
      "super-only",
    );
    expect(sink.superRows).toHaveLength(0);
  });
});

// protects=a label saved between two batches grades the rest of the file before the gate; fails_when=the
// labels are read once per run; no_claim=the label store itself (attackerAddressSync.test.ts)
describe("runVelociraptorBulk — attacker labels (#4029)", () => {
  it("asks for the labels again for every batch", async () => {
    let labelled = false;
    const sink = memorySink({ batchRows: 10, gate: "Medium" });
    sink.openAttackerRaise = async () => {
      const asked = labelled;
      return (events) => (asked ? events.map((e) => ({ ...e, severity: "High" as const })) : events);
    };
    const rows = Array.from({ length: 30 }, (_, i) => mftRow(i + 1));
    const opts = { ...baseOpts(), onProgress: () => (labelled = true) };
    await runVelociraptorBulk(sink, "c1", artifactMap(rows), opts, "forensic");
    expect(sink.forensic).toHaveLength(20);
    expect(sink.superRows.filter((e) => e.severity === "High")).toEqual([]);
  });
});

describe("importVelociraptorBulk — the forensic entry", () => {
  it("records the note and IOCs with one small whole-state merge and keeps the appended rows", async () => {
    const { ctx, stateStore } = await contextWithStore();
    const rows = Array.from({ length: 40 }, (_, i) => mftRow(i + 1));
    rows[10] = mftRow(11, PROMOTED_PATH);
    const sink = memorySink({ batchRows: 10, promote: (e) => (e.path ?? "").endsWith("dropper.ps1") });
    // Route the sink's forensic append at the real store so the final save is tested against it.
    sink.appendForensic = (caseId, events) => stateStore.appendForensicEvents(caseId, events);
    const state = await importVelociraptorBulk(ctx, sink, "c1", artifactMap(rows), baseOpts());
    expect(state).not.toBeNull();
    const reloaded = await stateStore.load("c1");
    expect(reloaded.forensicTimeline.map((e) => e.path)).toEqual([PROMOTED_PATH]);
    expect(reloaded.forensicTimeline[0].severity).toBe("High");
    const note = reloaded.timeline.at(-1)?.description ?? "";
    expect(note).toMatch(
      /Velociraptor import \(artifact-map, bulk path: 4 batch\(es\) of 10 rows\): 40 event\(s\) from 40 row\(s\); 1 kept in the forensic timeline, 40 in the super-timeline/,
    );
  });
});

describe("runVelociraptorBulk — a failed run rolls back its own rows (#1480)", () => {
  // A JSON array export cut short: the row reader throws on the unterminated last element after
  // every earlier batch has landed.
  function truncatedArray(n: number): string {
    const full = JSON.stringify(Array.from({ length: n }, (_, i) => mftRow(i + 1)));
    return full.slice(0, full.length - 40);
  }

  it("a truncated array throws after batches landed, and the run's rows are gone", async () => {
    // Batch 3 holds rows 21–29 when row 30 fails to parse; the message names the row.
    const sink = memorySink({ batchRows: 10, gate: "Info" });
    await expect(
      runVelociraptorBulk(
        sink,
        "c1",
        truncatedArray(30),
        baseOpts("0018_velo-flow_Windows.NTFS.MFT.json"),
        "forensic",
      ),
    ).rejects.toThrow(/row 30: unterminated array element/);
    expect(sink.rollbacks).toHaveLength(1);
    expect(sink.rollbacks[0].mode).toBe("forensic");
    expect(sink.forensic).toEqual([]);
    expect(sink.superRows).toEqual([]);
    expect(sink.logs.at(-1)).toMatch(
      /bulk FAILED at batch 3 \(rows 21–29\): row 30: unterminated array element — rolled back 20 forensic \/ 20 super row\(s\)/,
    );
    expect(sink.runs).toEqual([]); // no run record for a run that did not finish
  });

  it("rows another run owns, and rows from before the fence, survive the rollback", async () => {
    const sink = memorySink({ batchRows: 10, gate: "Info" });
    sink.superRows.push({ ...mftEvent("older"), importBatchId: "run-old" });
    // Another run's row above the fence, appended while this one ran (simulated by the first append).
    let injected = false;
    const append = sink.appendSuper;
    sink.appendSuper = async (caseId, events) => {
      const n = await append(caseId, events);
      if (!injected) {
        injected = true;
        sink.superRows.push({ ...mftEvent("theirs"), importBatchId: "run-theirs" });
      }
      return n;
    };
    await expect(
      runVelociraptorBulk(sink, "c1", truncatedArray(30), baseOpts(), "forensic"),
    ).rejects.toThrow();
    expect(sink.superRows.map((e) => e.id)).toEqual(["older", "theirs"]);
  });

  it("super-only mode rolls back the super-timeline only", async () => {
    const sink = memorySink({ batchRows: 10 });
    await expect(
      runVelociraptorBulk(
        sink,
        "c1",
        truncatedArray(30),
        { ...baseOpts(), idPrefix: "H.1-Windows.NTFS.MFT" },
        "super-only",
      ),
    ).rejects.toThrow();
    expect(sink.rollbacks[0].mode).toBe("super-only");
    expect(sink.rollbacks[0].fence).toBe(0);
    expect(sink.superRows).toEqual([]);
    expect(sink.logs.at(-1)).toMatch(/rolled back 0 forensic \/ 20 super row\(s\)/);
  });

  it("an append that throws after the forensic write still rolls back the forensic rows", async () => {
    const sink = memorySink({ batchRows: 10, gate: "Info" });
    let calls = 0;
    sink.appendSuper = async () => {
      if (++calls === 2) throw new Error("disk full");
      return { retained: 0, evicted: NO_EVICTION };
    };
    await expect(
      runVelociraptorBulk(
        sink,
        "c1",
        artifactMap(Array.from({ length: 30 }, (_, i) => mftRow(i + 1))),
        baseOpts(),
        "forensic",
      ),
    ).rejects.toThrow(/disk full/);
    expect(sink.forensic).toEqual([]);
    expect(sink.logs.at(-1)).toMatch(
      /bulk FAILED at batch 2 \(rows 11–20\): disk full — rolled back 20 forensic/,
    );
  });

  it("a rollback that itself fails is logged and the original error still surfaces", async () => {
    const sink = memorySink({ batchRows: 10, gate: "Info" });
    sink.rollback = async () => {
      throw new Error("worker gone");
    };
    await expect(runVelociraptorBulk(sink, "c1", truncatedArray(30), baseOpts(), "forensic")).rejects.toThrow(
      /unterminated array element/,
    );
    expect(sink.logs.at(-1)).toMatch(/rollback FAILED: worker gone — the run's rows remain/);
  });

  it("the forensic entry rolls back when the final merge or save fails", async () => {
    const { ctx, stateStore } = await contextWithStore();
    const rows = Array.from({ length: 40 }, (_, i) => mftRow(i + 1));
    rows[10] = mftRow(11, PROMOTED_PATH);
    const sink = memorySink({ batchRows: 10, promote: (e) => (e.path ?? "").endsWith("dropper.ps1") });
    sink.appendForensic = (caseId, events) => stateStore.appendForensicEvents(caseId, events);
    sink.beginRun = () => stateStore.importRowIdMark("c1");
    sink.rollback = async (caseId, run) => {
      sink.rollbacks.push(run);
      const undone = await stateStore.rollbackImportBatch(caseId, run.fence, run.importBatchId, [
        "forensicTimeline",
      ]);
      sink.superRows = [];
      return { forensic: undone.forensicTimeline.deleted, super: 0, tags: 0 };
    };
    ctx.mergeWithAliases = async () => {
      throw new Error("merge exploded");
    };
    await expect(importVelociraptorBulk(ctx, sink, "c1", artifactMap(rows), baseOpts())).rejects.toThrow(
      /merge exploded/,
    );
    expect(sink.rollbacks).toHaveLength(1);
    expect((await stateStore.load("c1")).forensicTimeline).toEqual([]);
    expect(sink.logs.at(-1)).toMatch(
      /bulk FAILED after the batches, in the final merge: merge exploded — rolled back 1 forensic/,
    );
    expect(sink.commits).toBe(0); // #2816: a run that rolls back never reaches the commit pass
  });
});

// #2816: the cap's evictions of rows the case held BEFORE the run are held until the run commits —
// each append is given the run's fence, and one plain cap pass runs at the commit point. A run
// that fails never runs it, so its rollback finds every earlier row still there.
describe("runVelociraptorBulk — the super-timeline cap waits for the run's commit (#2816)", () => {
  const thirty = () => artifactMap(Array.from({ length: 30 }, (_, i) => mftRow(i + 1)));
  const evictedAtCommit = {
    count: 14,
    setAside: 2,
    from: "2025-01-01T00:00:00Z",
    to: "2025-01-02T00:00:00Z",
  };
  function truncatedArray(n: number): string {
    const full = JSON.stringify(Array.from({ length: n }, (_, i) => mftRow(i + 1)));
    return full.slice(0, full.length - 40);
  }

  it("super-only: every append carries the fence and the cap runs once, at the end of the run", async () => {
    const sink = memorySink({ batchRows: 10 });
    sink.beginRun = async () => 7;
    sink.commitSuperCap = async () => {
      sink.commits++;
      return evictedAtCommit;
    };
    const res = await runVelociraptorBulk(sink, "c1", thirty(), baseOpts(), "super-only");
    expect(sink.holds).toEqual([7, 7, 7]);
    expect(sink.commits).toBe(1);
    // What the commit pass dropped is what the run reports, as an append's eviction always was.
    expect(res?.superEvicted).toEqual(evictedAtCommit);
    expect(sink.logs.at(-1)).toMatch(/super \+30\/-14 at the super-timeline cap \(2 set aside by a rule\)/);
  });

  it("forensic: the driver alone does not commit — the final merge is the commit point", async () => {
    const sink = memorySink({ batchRows: 10, gate: "Info" });
    await runVelociraptorBulk(sink, "c1", thirty(), baseOpts(), "forensic");
    expect(sink.holds).toEqual([0, 0, 0]);
    expect(sink.commits).toBe(0);
  });

  it("forensic: the cap runs once, after the final merge saved", async () => {
    const { ctx, stateStore } = await contextWithStore();
    const sink = memorySink({ batchRows: 10, gate: "Info" });
    sink.appendForensic = (caseId, events) => stateStore.appendForensicEvents(caseId, events);
    let noteSavedAtCommit = false;
    sink.commitSuperCap = async () => {
      sink.commits++;
      noteSavedAtCommit = (await stateStore.load("c1")).timeline.length > 0;
      return evictedAtCommit;
    };
    await importVelociraptorBulk(ctx, sink, "c1", thirty(), baseOpts());
    expect(sink.commits).toBe(1);
    expect(noteSavedAtCommit).toBe(true);
    expect(sink.logs.at(-1)).toMatch(
      /the super-timeline cap dropped 14 older row\(s\) \(2 set aside by a rule\) now that the import is complete/,
    );
  });

  it.each(["forensic", "super-only"] as const)(
    "%s: a failure at a later batch runs no commit pass",
    async (mode) => {
      const sink = memorySink({ batchRows: 10, gate: "Info" });
      await expect(runVelociraptorBulk(sink, "c1", truncatedArray(30), baseOpts(), mode)).rejects.toThrow(
        /unterminated array element/,
      );
      expect(sink.holds).toEqual([0, 0]); // two batches landed, both held
      expect(sink.rollbacks).toHaveLength(1);
      expect(sink.commits).toBe(0);
    },
  );

  it("a commit pass that fails is logged, and the import still succeeds", async () => {
    const sink = memorySink({ batchRows: 10 });
    sink.commitSuperCap = async () => {
      throw new Error("worker gone");
    };
    const res = await runVelociraptorBulk(sink, "c1", thirty(), baseOpts(), "super-only");
    expect(res?.superAppended).toBe(30);
    expect(sink.rollbacks).toEqual([]);
    expect(sink.logs.some((l) => /super-timeline cap pass FAILED: worker gone/.test(l))).toBe(true);
  });

  it("a sink with no commit step is given no hold, so its cap behaves as it always did", async () => {
    const sink = memorySink({ batchRows: 10 });
    delete sink.commitSuperCap;
    let opened = 0;
    sink.holdSuperEvictions = () => {
      opened++;
      return () => {};
    };
    await runVelociraptorBulk(sink, "c1", thirty(), baseOpts(), "super-only");
    expect(sink.holds).toEqual([undefined, undefined, undefined]);
    expect(opened).toBe(0); // #3572: nor are the case's unstar evictions held
  });

  // #3572: while a fenced run is open the case's unstar evictions are held — through every batch
  // and any rollback — and released once the commit point passed, BEFORE the commit cap pass.
  function trackHold(sink: MemorySink): { held: () => boolean; seen: string[] } {
    let open = 0;
    const seen: string[] = [];
    sink.holdSuperEvictions = () => {
      open++;
      let done = false;
      return () => {
        if (!done) open--;
        done = true;
      };
    };
    const append = sink.appendSuper.bind(sink);
    sink.appendSuper = (c, e, h) => (seen.push(`append:${open}`), append(c, e, h));
    const rollback = sink.rollback.bind(sink);
    sink.rollback = (c, r) => (seen.push(`rollback:${open}`), rollback(c, r));
    const commit = sink.commitSuperCap!.bind(sink);
    sink.commitSuperCap = (c) => (seen.push(`commit:${open}`), commit(c));
    return { held: () => open > 0, seen };
  }

  it("super-only: the hold covers every batch and ends before the commit pass", async () => {
    const sink = memorySink({ batchRows: 10 });
    const t = trackHold(sink);
    await runVelociraptorBulk(sink, "c1", thirty(), baseOpts(), "super-only");
    expect(t.seen).toEqual(["append:1", "append:1", "append:1", "commit:0"]);
    expect(t.held()).toBe(false);
  });

  it.each(["forensic", "super-only"] as const)(
    "%s: a failed run keeps the hold through its rollback, then ends it",
    async (mode) => {
      const sink = memorySink({ batchRows: 10, gate: "Info" });
      const t = trackHold(sink);
      const { ctx } = await contextWithStore();
      const run =
        mode === "forensic"
          ? importVelociraptorBulk(ctx, sink, "c1", truncatedArray(30), baseOpts())
          : runVelociraptorBulk(sink, "c1", truncatedArray(30), baseOpts(), mode);
      await expect(run).rejects.toThrow(/unterminated array element/);
      expect(t.seen).toEqual(["append:1", "append:1", "rollback:1"]);
      expect(t.held()).toBe(false);
    },
  );

  it("forensic: the hold lasts until the final merge saved, and ends before the commit pass", async () => {
    const { ctx, stateStore } = await contextWithStore();
    const sink = memorySink({ batchRows: 10, gate: "Info" });
    sink.appendForensic = (caseId, events) => stateStore.appendForensicEvents(caseId, events);
    const t = trackHold(sink);
    let heldInMerge = false;
    const merge = ctx.mergeWithAliases.bind(ctx);
    ctx.mergeWithAliases = (...a: Parameters<typeof merge>) => ((heldInMerge = t.held()), merge(...a));
    await importVelociraptorBulk(ctx, sink, "c1", thirty(), baseOpts());
    expect(heldInMerge).toBe(true);
    expect(t.seen).toEqual(["append:1", "append:1", "append:1", "commit:0"]);
    expect(t.held()).toBe(false);
  });

  it("forensic: a merge failure keeps the hold through the rollback, then ends it", async () => {
    const { ctx } = await contextWithStore();
    const sink = memorySink({ batchRows: 10, gate: "Info" });
    const t = trackHold(sink);
    ctx.mergeWithAliases = async () => {
      throw new Error("merge exploded");
    };
    await expect(importVelociraptorBulk(ctx, sink, "c1", thirty(), baseOpts())).rejects.toThrow(
      /merge exploded/,
    );
    expect(t.seen).toEqual(["append:1", "append:1", "append:1", "rollback:1"]);
    expect(t.held()).toBe(false);
  });
});

// #2816 review: a forensic run's caller gets back the case state only, so what the cap dropped —
// in the run's batches and in its commit pass — reached the server log and nothing the analyst
// reads. The forensic entry now hands the whole run's eviction to `onSuperEvicted`, once, after it
// committed; the route or hunt merges it into the import record.
describe("importVelociraptorBulk — what the cap dropped reaches the import's caller (#2816)", () => {
  const fifteen = () => artifactMap(Array.from({ length: 15 }, (_, i) => mftRow(i + 1)));
  // A row the case held before the run: one a minute from 2025-03-01T00:00Z, oldest first.
  const earlier = (i: number): ForensicEvent => ({
    ...mftEvent(`old-${String(i).padStart(2, "0")}`),
    timestamp: new Date(Date.UTC(2025, 2, 1, 0, i)).toISOString(),
    description: `earlier row ${i}`,
  });

  it("a full super-timeline and an Info-only import: the count and time span of the rows dropped", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-bulk-evict-"));
    const caseStore = new CaseStore(root);
    await caseStore.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
    const stateStore = new StateStore(caseStore);
    const superStore = new SuperTimelineStore(caseStore, 20);
    await superStore.append(
      "c1",
      Array.from({ length: 20 }, (_, i) => earlier(i)),
    );
    const sink = buildBulkImportSink({
      stateStore,
      superTimelineStore: superStore,
      log: () => {},
      env: { DFIR_IMPORT_BATCH_ROWS: "5" },
    })!;
    const ctx: ImportContext = {
      opts: { stateStore },
      withStateLock: (_caseId, fn) => fn(),
      mergeWithAliases: async (state, delta, c) => mergeDelta(state, delta, c),
    };
    const reported: SuperEviction[] = [];
    const state = await importVelociraptorBulk(ctx, sink, "c1", fifteen(), {
      ...baseOpts(),
      onSuperEvicted: (e) => reported.push(e),
    });

    expect(state?.forensicTimeline).toEqual([]); // Info only: nothing for a later settle to dual-write
    expect((await superStore.meta("c1")).rows).toBe(20);
    // The 15 oldest earlier rows went, at the commit pass: minutes 0–14 of 2025-03-01.
    expect(reported).toEqual([
      { count: 15, setAside: 0, from: "2025-03-01T00:00:00.000Z", to: "2025-03-01T00:14:00.000Z" },
    ]);
  });

  it("reports the batches' own evictions and the commit pass as one eviction, once", async () => {
    const { ctx } = await contextWithStore();
    const sink = memorySink({ batchRows: 10 });
    const inRun = { count: 3, setAside: 1, from: "2026-01-01T00:00:01Z", to: "2026-01-01T00:00:03Z" };
    const atCommit = { count: 14, setAside: 2, from: "2025-01-01T00:00:00Z", to: "2025-01-02T00:00:00Z" };
    let appends = 0;
    sink.appendSuper = async (_c, events) => ({
      retained: events.length,
      evicted: ++appends === 2 ? inRun : NO_EVICTION,
    });
    sink.commitSuperCap = async () => atCommit;
    const reported: SuperEviction[] = [];
    await importVelociraptorBulk(ctx, sink, "c1", fifteen(), {
      ...baseOpts(),
      onSuperEvicted: (e) => reported.push(e),
    });
    expect(reported).toEqual([
      { count: 17, setAside: 3, from: "2025-01-01T00:00:00Z", to: "2026-01-01T00:00:03Z" },
    ]);
  });

  // The settle offers the import's graded rows to the super-timeline again and reports the row that
  // then goes for good, so the run leaves out the dropped rows the settle puts back (#2816 review).
  it.each([
    {
      missing: 6,
      expected: [{ count: 8, setAside: 2, from: "2025-01-01T00:00:00Z", to: "2025-01-02T00:00:00Z" }],
    },
    {
      missing: 13,
      expected: [{ count: 1, setAside: 1, from: "2025-01-01T00:00:00Z", to: "2025-01-02T00:00:00Z" }],
    },
    { missing: 14, expected: [] },
    { missing: 99, expected: [] },
  ])("leaves out $missing dropped row(s) the settle puts back", async ({ missing, expected }) => {
    const { ctx } = await contextWithStore();
    const sink = memorySink({ batchRows: 10 });
    sink.commitSuperCap = async () => ({
      count: 14,
      setAside: 2,
      from: "2025-01-01T00:00:00Z",
      to: "2025-01-02T00:00:00Z",
    });
    const asked: BulkRunHandle[] = [];
    sink.superMissingOfRun = async (_c, run) => {
      asked.push(run);
      return missing;
    };
    const reported: SuperEviction[] = [];
    await importVelociraptorBulk(ctx, sink, "c1", fifteen(), {
      ...baseOpts(),
      onSuperEvicted: (e) => reported.push(e),
    });
    expect(asked).toHaveLength(1);
    expect(asked[0]?.mode).toBe("forensic");
    expect(reported).toEqual(expected);
  });

  it("reports the run's eviction whole, and says so, when the put-back rows cannot be read", async () => {
    const { ctx } = await contextWithStore();
    const sink = memorySink({ batchRows: 10 });
    const atCommit = { count: 14, setAside: 2, from: "2025-01-01T00:00:00Z", to: "2025-01-02T00:00:00Z" };
    sink.commitSuperCap = async () => atCommit;
    sink.superMissingOfRun = async () => {
      throw new Error("worker gone");
    };
    const reported: SuperEviction[] = [];
    await importVelociraptorBulk(ctx, sink, "c1", fifteen(), {
      ...baseOpts(),
      onSuperEvicted: (e) => reported.push(e),
    });
    expect(reported).toEqual([atCommit]);
    expect(sink.logs.some((l) => /worker gone — the import record may count a row twice/.test(l))).toBe(true);
  });

  // #2831: a hunt collect settles once for all its artifacts, so it measures the put-back rows
  // itself. The run then hands over what its cap passes dropped, whole, and the run to ask about.
  it("hands a collect the run's raw eviction and its handle, and does not measure the put-back rows", async () => {
    const { ctx } = await contextWithStore();
    const sink = memorySink({ batchRows: 10 });
    const atCommit = { count: 14, setAside: 2, from: "2025-01-01T00:00:00Z", to: "2025-01-02T00:00:00Z" };
    sink.commitSuperCap = async () => atCommit;
    let asked = 0;
    sink.superMissingOfRun = async () => {
      asked++;
      return 6;
    };
    const runs: { raw: SuperEviction | undefined; run: BulkRunHandle }[] = [];
    const net: SuperEviction[] = [];
    await importVelociraptorBulk(ctx, sink, "c1", fifteen(), {
      ...baseOpts(),
      onRunEvicted: (raw, run) => runs.push({ raw, run }),
      onSuperEvicted: (e) => net.push(e),
    });
    expect(runs).toHaveLength(1);
    expect(runs[0]?.raw).toEqual(atCommit);
    expect(runs[0]?.run.mode).toBe("forensic");
    expect(runs[0]?.run.importBatchId).toBeTruthy();
    expect(asked).toBe(0);
    expect(net).toEqual([]);
  });

  it("hands a collect the run also when its own cap passes dropped nothing", async () => {
    const { ctx } = await contextWithStore();
    const runs: BulkRunHandle[] = [];
    await importVelociraptorBulk(ctx, memorySink({ batchRows: 10 }), "c1", fifteen(), {
      ...baseOpts(),
      onRunEvicted: (raw, run) => {
        expect(raw?.count ?? 0).toBe(0);
        runs.push(run);
      },
    });
    expect(runs).toHaveLength(1);
  });

  it("reports nothing when the cap dropped nothing, and nothing for a run that rolled back", async () => {
    const { ctx } = await contextWithStore();
    const reported: SuperEviction[] = [];
    const opts = { ...baseOpts(), onSuperEvicted: (e: SuperEviction) => reported.push(e) };
    const committed = memorySink({ batchRows: 10 });
    await importVelociraptorBulk(ctx, committed, "c1", fifteen(), opts);
    expect(committed.runs).toHaveLength(1); // written after the final merge saved (#3576)
    expect(committed.runs[0]).toMatchObject({ mode: "forensic", rows: 15 });

    const failing = memorySink({ batchRows: 10 });
    failing.appendSuper = async (_c, events) => ({
      retained: events.length,
      evicted: { count: 4, setAside: 0, from: "2026-01-01T00:00:01Z", to: "2026-01-01T00:00:04Z" },
    });
    const broken: ImportContext = {
      ...ctx,
      mergeWithAliases: async () => {
        throw new Error("merge failed");
      },
    };
    await expect(importVelociraptorBulk(broken, failing, "c1", fifteen(), opts)).rejects.toThrow(
      /merge failed/,
    );
    expect(failing.rollbacks).toHaveLength(1);
    expect(reported).toEqual([]);
    expect(failing.runs).toEqual([]); // a rolled-back run leaves no run record (#3576)
  });
});

describe("bulk path switches", () => {
  it("applies only with a sink and at or above the byte threshold", () => {
    const sink = memorySink({ minBytes: 100 });
    expect(bulkPathApplies(undefined, "x".repeat(1000))).toBe(false);
    expect(bulkPathApplies(sink, "x".repeat(99))).toBe(false);
    expect(bulkPathApplies(sink, "x".repeat(100))).toBe(true);
  });

  it("reads the two settings with safe defaults", () => {
    expect(readBulkBatchRows({})).toBe(5000);
    expect(readBulkBatchRows({ DFIR_IMPORT_BATCH_ROWS: "250" })).toBe(250);
    expect(readBulkBatchRows({ DFIR_IMPORT_BATCH_ROWS: "0" })).toBe(5000);
    expect(readBulkBatchRows({ DFIR_IMPORT_BATCH_ROWS: "abc" })).toBe(5000);
    expect(readBulkMinBytes({})).toBe(8 * 1024 * 1024);
    expect(readBulkMinBytes({ DFIR_IMPORT_BULK_MIN_MB: "0" })).toBe(0);
    expect(readBulkMinBytes({ DFIR_IMPORT_BULK_MIN_MB: "1.5" })).toBe(1.5 * 1024 * 1024);
    expect(readBulkMinBytes({ DFIR_IMPORT_BULK_MIN_MB: "-1" })).toBe(8 * 1024 * 1024);
  });
});

describe("memory bound", () => {
  it("holds well under the whole-file expansion for 60k MFT rows", async () => {
    // Deliberately loose: the whole-file path would hold ~60k rows + 60k mapped + 60k grouped +
    // 60k forensic copies at once (hundreds of MB); a batched run of 5000 must stay far below.
    const rows = Array.from({ length: 60_000 }, (_, i) => mftRow(i + 1));
    const text = artifactMap(rows);
    rows.length = 0;
    const sink = memorySink({ batchRows: 5000, taggerOff: true });
    // do not retain: the store would not either
    sink.appendSuper = async (_c, events) => ({ retained: events.length, evicted: NO_EVICTION });
    global.gc?.();
    const before = process.memoryUsage().heapUsed;
    let peak = before;
    const origLog = sink.log;
    sink.log = (m) => {
      peak = Math.max(peak, process.memoryUsage().heapUsed);
      origLog(m);
    };
    const res = await runVelociraptorBulk(sink, "c1", text, baseOpts(), "forensic");
    expect(res!.rows).toBe(60_000);
    expect(res!.batches).toBe(12);
    expect(peak - before).toBeLessThan(300 * 1024 * 1024);
  }, 60_000);
});

describe("runVelociraptorBulk — host identity does not depend on row order or batch size (#1489)", () => {
  // A GUI export of Windows.EventLogs.CondensedAccountUsage: the rows written under the machine's
  // old name come FIRST and the rows that prove the rename come last — after the first batch would
  // already have been written. The evidence-only pass runs before any batch, so both drivers agree.
  const condensed = (over: Record<string, unknown>) => ({
    EventTime: "2026-08-26T13:49:52Z",
    EventID: 4648,
    Description: "LOGON_ATTEMPT_EXPLICIT_CREDENTIALS",
    DomainName: "WORKGROUP",
    LogonId: 999,
    CredentialsUsedFor4648: "Font Driver Host\\UMFD-0",
    LogonType: "-",
    IpAddress: "-",
    ClientName: "-",
    ...over,
  });
  const rows = [
    condensed({
      EventTime: "2025-12-05T03:27:45Z",
      Computer: "WIN-UK1GV882OK6",
      EventID: 4647,
      Description: "ACCOUNT_INITITATED_LOGOFF",
      DomainName: "WIN-UK1GV882OK6",
      UserName: "Administrator",
      LogonId: 359797,
    }),
    condensed({ Computer: "WIN-0NNTB2RTNB1", UserName: "WIN-UK1GV882OK6$" }),
    condensed({
      EventTime: "2026-08-26T13:52:06Z",
      Computer: "DESKTOP-16OJFO6",
      UserName: "WIN-0NNTB2RTNB1$",
    }),
  ];

  it("a row under the old name in batch 1 lands on the current host, with the note", async () => {
    const sink = memorySink({ batchRows: 1, gate: "Info" });
    await runVelociraptorBulk(
      sink,
      "c1",
      JSON.stringify({ "Windows.EventLogs.CondensedAccountUsage": rows }),
      baseOpts("0010_Windows.EventLogs.CondensedAccountUsage.json"),
      "super-only",
    );
    const events = sink.superRows.filter((e) => !/ was named .* until /.test(e.description));
    expect(events).toHaveLength(3);
    expect(new Set(events.map((e) => e.asset))).toEqual(new Set(["DESKTOP-16OJFO6"]));
    expect(events[0].description).toContain("[logged under former hostname WIN-UK1GV882OK6]");
    expect(sink.superRows.filter((e) => / was named .* until /.test(e.description))).toHaveLength(2);
  });
});

describe("runVelociraptorBulk — the collector's children do not depend on row order or batch size (#1500)", () => {
  // The Chainsaw artifact lists the spawned PowerShell's `net.exe users` child BEFORE the spawn
  // itself. With one row per batch the child is written before the spawn is ever mapped — so the
  // evidence-only pass primes the spawn ledger first, as it does for hostnames (#1489).
  const SYSTEM = "NT AUTHORITY\\SYSTEM";
  const SPAWN_GUID = "6FEF6725-4856-6AB1-F501-000000000A00";
  const sysmon = (
    eid: number,
    time: string,
    detection: string,
    severity: string,
    ed: Record<string, unknown>,
  ) => ({
    EventTime: time,
    Detection: detection,
    Severity: severity,
    "Rule Group": "Sigma",
    Computer: "DESKTOP-16OJFO6",
    Channel: "Microsoft-Windows-Sysmon/Operational",
    EventID: eid,
    SystemData: {
      Channel: "Microsoft-Windows-Sysmon/Operational",
      Computer: "DESKTOP-16OJFO6",
      EventID: eid,
      Execution_attributes: { ProcessID: 3556, ThreadID: 1 },
      Security_attributes: { UserID: "S-1-5-18" },
    },
    EventData: ed,
  });
  const child = sysmon(1, "2026-09-21T15:08:18.264Z", "Local Accounts Discovery", "low", {
    CommandLine: '"C:\\WINDOWS\\system32\\net.exe" users',
    Image: "C:\\Windows\\System32\\net.exe",
    ParentImage: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    ParentProcessId: 5580,
    ProcessGuid: "6FEF6725-4862-6AB1-FC01-000000000A00",
    ParentProcessGuid: SPAWN_GUID,
    ProcessId: 6012,
    User: SYSTEM,
  });
  const spawn = sysmon(
    1,
    "2026-09-21T15:08:06.679Z",
    "Non Interactive PowerShell Process Spawned",
    "medium",
    {
      CommandLine:
        'powershell -ExecutionPolicy bypass -command "import-module \\"C:\\Program Files\\Velociraptor\\Tools\\tmp15148342\\PersistenceSniper\\PersistenceSniper.psm1\\""',
      Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      ParentImage: "C:\\Program Files\\Velociraptor\\Velociraptor.exe",
      ParentProcessId: 8420,
      ProcessGuid: SPAWN_GUID,
      ProcessId: 5580,
      User: SYSTEM,
    },
  );

  it("a child in batch 1 is graded as the collector's when its spawn only arrives in batch 2", async () => {
    const sink = memorySink({ batchRows: 1, gate: "Info" });
    await runVelociraptorBulk(
      sink,
      "c1",
      JSON.stringify({ "Windows.EventLogs.Chainsaw": [child, spawn] }),
      baseOpts("0014_Windows.EventLogs.Chainsaw.json"),
      "super-only",
    );
    const net = sink.superRows.find((e) => e.description.includes("net.exe"));
    expect(net?.severity).toBe("Info");
    expect(net?.origin).toBe("collector");
    // The evidence pass mapped the spawn through a scratch context: no duplicate host tally or IOCs.
    expect(sink.superRows.filter((e) => e.description.includes("(EID 1)"))).toHaveLength(2);
  });

  // The rename evidence comes LAST: the spawn is primed while the box still resolves to its old
  // name and the child is mapped after the 6011 re-homed everything. The claim is filed under the
  // record's own Computer too, so the two still meet (Codex, review of #1500).
  it("a rename learned after the spawn was primed does not lose its children", async () => {
    const under = (row: ReturnType<typeof sysmon>, computer: string) => ({
      ...row,
      Computer: computer,
      SystemData: { ...row.SystemData, Computer: computer },
    });
    const rename = {
      System: {
        Provider: { Name: "EventLog" },
        EventID: { Value: 6011 },
        TimeCreated: { SystemTime: "2026-09-21T15:09:00Z" },
        Channel: "System",
        Computer: "DESKTOP-16OJFO6",
      },
      EventData: { Data: ["WIN-0NNTB2RTNB1", "DESKTOP-16OJFO6"] },
    };
    const sink = memorySink({ batchRows: 1, gate: "Info" });
    await runVelociraptorBulk(
      sink,
      "c1",
      JSON.stringify({
        "Windows.EventLogs.Chainsaw": [
          under(child, "WIN-0NNTB2RTNB1"),
          under(spawn, "WIN-0NNTB2RTNB1"),
          rename,
        ],
      }),
      baseOpts("0014_Windows.EventLogs.Chainsaw.json"),
      "super-only",
    );
    const net = sink.superRows.find((e) => e.description.includes("net.exe"));
    expect(net?.asset).toBe("DESKTOP-16OJFO6");
    expect(net?.severity).toBe("Info");
    expect(net?.origin).toBe("collector");
  });
});

// #1558: the bounded driver notes copies of one source file per batch, as the whole-file driver does.
describe("runVelociraptorBulk — shared source mtime", () => {
  it("notes 2+ copied-file rows that share one modified second", async () => {
    const copy = (file: string, created: string) => ({
      _Source: "DetectRaptor.Windows.Detection.MFT",
      Detection: { Name: "Suspicious Location", StringHit: ".exe", Criticality: "High" },
      InUse: true,
      OSPath: `\\\\.\\C:\\ProgramData\\${file}`,
      IsDir: false,
      SITimestamps: { Created0x10: created, LastModified0x10: "2025-12-05T02:54:10.1128473Z" },
      FNTimestamps: { Created0x30: created },
      Fqdn: "workstation01.example.com",
    });
    const rows = [
      copy("VeeamHax.exe", "2026-09-22T14:38:34.1968708Z"),
      copy("msxsl.exe", "2026-09-22T14:37:51.8296767Z"),
    ];
    const sink = memorySink();
    const text = JSON.stringify({ "DetectRaptor.Windows.Detection.MFT": rows });
    await runVelociraptorBulk(sink, "c1", text, baseOpts(), "forensic");
    const notes = [...sink.forensic, ...sink.superRows].filter((e) =>
      e.description.includes("[shared source mtime: 2 copies of one source file, not timestomping]"),
    );
    expect(new Set(notes.map((e) => e.description.match(/\w+\.exe/)?.[0]))).toEqual(
      new Set(["VeeamHax.exe", "msxsl.exe"]),
    );
  });
});

// #1555: the two things the collector's PersistenceSniper run needs from the bulk driver.
describe("importVelociraptorBulk — the collector's runspace and a mentioned IOC (#1555)", () => {
  const HOST_ID = "eb783a16-e551-468f-9e88-5aadff244ce0";
  const RUNSPACE = "d7fbdd55-850a-417f-8054-35baf6a0203f";
  const PSNIPER =
    "C:\\Program Files\\Velociraptor\\Tools\\tmp523676455\\PersistenceSniper\\PersistenceSniper.psm1";
  const BITS = "C:\\WINDOWS\\system32\\WindowsPowerShell\\v1.0\\Modules\\BitsTransfer\\BitsTransfer.psm1";
  // The real INC-2026-003 4103 shape (DetectRaptor.Windows.Detection.Evtx), payload trimmed.
  const row4103 = (scriptName: string, payload: string) => ({
    EventTime: "2026-09-22T17:28:44Z",
    Computer: "DESKTOP-16OJFO6",
    Detection: { Name: "T1059.001-Mimikatz Execution via PowerShell", EventId: "^(4103)$", Regex: "AdjPriv" },
    Channel: "Microsoft-Windows-PowerShell/Operational",
    EventID: 4103,
    UserSID: "S-1-5-18",
    EventData: {
      ContextInfo:
        `        Severity = Informational\r\n        Host Name = ConsoleHost\r\n        Host ID = ${HOST_ID}\r\n` +
        `        Host Application = powershell -ExecutionPolicy bypass -command import-module "${PSNIPER}"\r\n` +
        `        Runspace ID = ${RUNSPACE}\r\n        Command Name = Add-Type\r\n        Script Name = ${scriptName}\r\n` +
        `        User = WORKGROUP\\SYSTEM\r\n        Shell ID = Microsoft.PowerShell\r\n`,
      UserData: "",
      Payload: payload,
    },
    Message: payload,
    Fqdn: "DESKTOP-16OJFO6.example.com",
  });
  const evtxMap = (rows: object[]) => JSON.stringify({ "DetectRaptor.Windows.Detection.Evtx": rows });

  // The BitsTransfer record is in batch 1, the PersistenceSniper record that proves the runspace in
  // batch 2. Batch 1 resolves before batch 2 is read, so the seed must come from the evidence pass.
  it("links a system-Modules record to a runspace a LATER batch proves", async () => {
    const sink = memorySink({ batchRows: 1 });
    const rows = [
      row4103(
        BITS,
        'ParameterBinding(Add-Type): name="TypeDefinition"; value="using System; IsWow64Process2"',
      ),
      row4103(PSNIPER, 'ParameterBinding(Add-Type): name="MemberDefinition"; value="TokPriv1Luid AdjPriv"'),
    ];
    await runVelociraptorBulk(sink, "c1", evtxMap(rows), baseOpts("0007_velo-hunt_evtx.json"), "forensic");
    const bits = sink.superRows.find((e) => e.description.includes("IsWow64Process2"));
    expect(bits?.severity).toBe("Info");
    expect(bits?.origin).toBe("collector");
  });

  it("carries a mentioned IOC's provenance into the case", async () => {
    const { ctx, stateStore } = await contextWithStore();
    const sink = memorySink({ batchRows: 10 });
    const text = "Invoke-WebRequest https://stage.mentioned-only.test/a";
    const user = { ...row4103("C:\\Users\\v\\stage.ps1", text), UserSID: "S-1-5-21-1-2-3-1001" };
    await importVelociraptorBulk(ctx, sink, "c1", evtxMap([user]), baseOpts("0007_velo-hunt_evtx.json"));
    const url = (await stateStore.load("c1")).iocs.find(
      (i) => i.value === "https://stage.mentioned-only.test/a",
    );
    expect(url).toBeDefined();
    expect(url?.provenance).toBe("mentioned");
  });
});

// #1958 — the bulk flush lowers a generic Sysmon registry alert before the tagger, in the same
// position as #1530, and keeps a Run-key row at the rule's grade with no tagger at all.
describe("runVelociraptorBulk — generic Sysmon registry alerts (#1958)", () => {
  function sigmaRegRow(key: string, recordId: number) {
    return {
      Timestamp: `2026-08-30T15:02:4${recordId}.005Z`,
      Computer: "HOST-01",
      Channel: "Microsoft-Windows-Sysmon/Operational",
      EID: 13,
      Level: "medium",
      Title: "Reg Key Value Set (Sysmon Alert)",
      Tags: ["attack.defense-evasion", "attack.t1112"],
      RecordID: recordId,
      _Event: {
        System: {
          Provider: { Name: "Microsoft-Windows-Sysmon" },
          EventID: { Value: 13 },
          Channel: "Microsoft-Windows-Sysmon/Operational",
          Computer: "HOST-01",
        },
        EventData: {
          EventType: "SetValue",
          UtcTime: `2026-08-30 15:02:4${recordId}.005`,
          Image: "C:\\Windows\\System32\\svchost.exe",
          TargetObject: key,
          Details: "DWORD (0x00000001)",
        },
      },
      _Source: "Windows.Sigma.Base",
    };
  }

  it("lowers the ordinary-key row and keeps the Run-key row in the forensic table", async () => {
    const sink = memorySink({ taggerOff: true });
    const text = JSON.stringify({
      "Windows.Sigma.Base": [
        sigmaRegRow("HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Foo", 1),
        sigmaRegRow("HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\\Updater", 2),
      ],
    });
    const res = await runVelociraptorBulk(
      sink,
      "c1",
      text,
      baseOpts("0019_velo-flow_Windows.Sigma.Base.json"),
      "forensic",
    );
    expect(res).not.toBeNull();
    const ordinary = sink.superRows.find((e) => e.description.includes("AppCompatFlags"));
    expect(ordinary?.severity).toBe("Info");
    expect(ordinary?.description).toContain("generic Sysmon alert");
    expect(sink.forensic.map((e) => e.description).join("\n")).not.toContain("AppCompatFlags");
    const run = sink.forensic.find((e) => e.description.includes("CurrentVersion\\Run\\"));
    expect(run?.severity).toBe("Medium");
  });
});

describe("runVelociraptorBulk — AI Agent Forensics clients sharing a host name (#2734)", () => {
  const ai = (clientId: string, mtime: string) => ({
    DFIRCompanionAIAgent: 1,
    Kind: "hit",
    Fqdn: "WS-01",
    ClientId: clientId,
    RuleSet: "synthetic",
    Family: "yara",
    RuleName: "Agent_Memory_Hidden_Instruction_Concealment",
    Grade: "High",
    FilePath: "C:\\x\\CLAUDE.md",
    ScanTime: "2026-11-19T10:00:00Z",
    FileMtime: mtime,
  });

  it("the first batch is labelled from the whole file, and the two clients stay two events", async () => {
    const sink = memorySink({ batchRows: 1, gate: "Info" });
    const rows = [ai("C.aaa111", "2026-11-12T03:14:00Z"), ai("C.bbb222", "2026-11-13T03:14:00Z")];
    await runVelociraptorBulk(
      sink,
      "c1",
      JSON.stringify({ "Custom.DFIRCompanion.AIAgentForensics.abc123": rows }),
      baseOpts("0011_Custom.DFIRCompanion.AIAgentForensics.abc123.json"),
      "super-only",
    );
    expect(sink.superRows.map((e) => e.asset).sort()).toEqual(["WS-01 (C.aaa111)", "WS-01 (C.bbb222)"]);
  });
});
