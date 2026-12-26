// #4086: a rule that notes an already-stored row (a later import, or a settle step) notes the
// super-timeline copy too, and the note is not part of the copy's identity. Real stores, real merge
// and settle. Synthetic data.
import { describe, expect, it } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { runInNewContext } from "node:vm";
import { CaseStore } from "../../src/storage/caseStore.js";
import { INVESTIGATION_DB_FILENAME, StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { SUPER_KEY_WORKER_SOURCE } from "../../src/analysis/caseSqliteWorkerSuperKey.js";
import {
  DERIVED_NOTE_NAMES,
  SUPER_KEYLESS_NOTE_NAMES,
  SUPER_RESTATED_NOTE_NAMES,
} from "../../src/analysis/derivedNoteNames.js";
import { restateAiReadingRows } from "../../src/analysis/aiPartnerRestate.js";
import { parseThorReport } from "../../src/analysis/thorImport.js";
import { captureImportBaseline, releaseImportBaseline } from "../../src/analysis/importBaseline.js";
import {
  applyRedo,
  applyUndo,
  deltaCheckpoint,
  ImportUndoStore,
  pushCheckpoint,
  runUndoStep,
} from "../../src/analysis/importUndo.js";
import { mergeDelta } from "../../src/analysis/stateMerge.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { AnalysisDelta } from "../../src/analysis/responseSchema.js";
import { settleForensicImport, type SettleDeps } from "../../src/routes/importSettle.js";
import { settleScope } from "../../src/routes/importSettleRows.js";

const row = (id: string, over: Partial<ForensicEvent>): ForensicEvent => ({
  id,
  timestamp: "2026-06-02T03:30:00Z",
  description: "event",
  severity: "Medium",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [`${id}.json`],
  asset: "ws-lab-07",
  ...over,
});
const upload = row("up", {
  description: "curl upload to https://files.invalid/",
  mitreTechniques: ["T1041"],
});
const staging = row("stage", {
  timestamp: "2026-06-02T03:10:00Z",
  description: "zip of C:\\share",
  mitreTechniques: ["T1560.001"],
});
const signIn = row("known", { description: "Sign-in - TargetUserName=jsmith @ ws-lab-07" });
const created = row("new", {
  timestamp: "2026-06-02T04:00:00Z",
  description: "A user account was created (EID 4720) - TargetUserName=jsm1th @ ws-lab-07",
});

async function world(rows: ForensicEvent[]) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-super-note-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases);
  await stateStore.save({ ...emptyState("c1"), forensicTimeline: rows });
  await superTimelineStore.append("c1", rows);
  const forensic = async (id: string) =>
    (await stateStore.load("c1")).forensicTimeline.find((e) => e.id === id)!;
  const copy = async (id: string) => (await superTimelineStore.get("c1", id))!;
  const superCount = async () => (await superTimelineStore.collect("c1", (e) => e.id)).length;
  return { cases, stateStore, superTimelineStore, forensic, copy, superCount };
}
type World = Awaited<ReturnType<typeof world>>;

const delta = (events: ForensicEvent[]): AnalysisDelta => ({
  findings: [],
  iocs: [],
  mitreTechniques: [],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "",
  summary: "",
  forensicEvents: events as AnalysisDelta["forensicEvents"],
});

/** One import: baseline, the real merge, the real settle. */
async function importRows(
  w: World,
  events: ForensicEvent[],
  deps: Partial<SettleDeps> = {},
  afterMerge?: (baseline: Awaited<ReturnType<typeof captureImportBaseline>>) => Promise<void>,
) {
  const before = await w.stateStore.load("c1");
  const baseline = await captureImportBaseline(w.stateStore, "c1");
  const ctx = { windowSequence: 1, timestamp: "2026-06-02T09:00:00Z", sourceScreenshots: [] };
  await w.stateStore.save(mergeDelta(before, delta(events), ctx));
  await afterMerge?.(baseline);
  await settleForensicImport(
    {
      stateStore: w.stateStore,
      superTimelineStore: w.superTimelineStore,
      autoTagImported: async () => {},
      ...deps,
    },
    "c1",
    baseline,
  );
  await releaseImportBaseline(w.stateStore, baseline);
  return { before, after: await w.stateStore.load("c1") };
}

async function undoable(
  w: World,
  step: { before: ReturnType<typeof emptyState>; after: ReturnType<typeof emptyState> },
) {
  const undoStore = new ImportUndoStore(w.cases);
  const checkpoint = deltaCheckpoint("json", "2026-06-02T09:00:00Z", step.before, step.after);
  await undoStore.mutate("c1", (stack) => ({ stack: pushCheckpoint(stack, checkpoint), result: undefined }));
  const locks = <T>(_c: string, fn: () => Promise<T>) => fn();
  return (s: typeof applyUndo) =>
    runUndoStep(
      {
        undoStore,
        stateStore: w.stateStore,
        superTimeline: w.superTimelineStore,
        importLock: { runExclusive: locks },
        runStateExclusive: locks,
      },
      "c1",
      s,
    );
}

const idOf = async (w: World, text: string) =>
  (await w.stateStore.load("c1")).forensicTimeline.find((e) => e.description.startsWith(text))!.id;

describe("the super-timeline copy takes a note a later import adds (#4086)", () => {
  it("notes the stored upload when the staging is imported later", async () => {
    const w = await world([upload]);
    await importRows(w, [staging], {}, async (baseline) => {
      const scope = await settleScope(w.stateStore, "c1", baseline);
      expect(scope.touchedKnown).toBe(true);
      expect(scope.touchedRowIds.length).toBeGreaterThan(0);
    });
    const forensic = await w.forensic("up");
    expect(forensic.description).toContain("[confirmed exfiltration:");
    expect((await w.copy("up")).description).toBe(forensic.description);
    expect((await w.copy("up")).severity).toBe("Medium");
  });

  it("says the same when the staging was stored first", async () => {
    const w = await world([staging]);
    await importRows(w, [upload]);
    const id = await idOf(w, upload.description);
    const forensic = await w.forensic(id);
    expect(forensic.description).toContain("[confirmed exfiltration:");
    expect((await w.copy(id)).description).toBe(forensic.description);
  });

  it("Undo takes the note off the copy and Redo puts it back", async () => {
    const w = await world([upload]);
    const step = await undoable(w, await importRows(w, [staging]));
    const noted = (await w.copy("up")).description;
    expect(noted).toContain("[confirmed exfiltration:");
    await step(applyUndo);
    expect((await w.copy("up")).description).toBe(upload.description);
    await step(applyRedo);
    expect((await w.copy("up")).description).toBe(noted);
  });

  it("takes a note off the copy when the import's merge withdrew it", async () => {
    const note = " [look-alike account: resembles another]";
    const w = await world([{ ...upload, description: upload.description + note }]);
    await importRows(w, [signIn], {}, async () => {
      const state = await w.stateStore.load("c1");
      await w.stateStore.save({
        ...state,
        forensicTimeline: state.forensicTimeline.map((e) =>
          e.id === "up" ? { ...e, description: upload.description } : e,
        ),
      });
    });
    expect((await w.copy("up")).description).toBe(upload.description);
  });

  it("notes a new row that a settle step noted after the dual-write", async () => {
    const w = await world([signIn]);
    await importRows(w, [created]);
    const id = await idOf(w, "A user account was created");
    const forensic = await w.forensic(id);
    expect(forensic.description).toContain("[look-alike account:");
    expect((await w.copy(id)).description).toBe(forensic.description);
  });

  const lower = (w: World) => async () => {
    const state = await w.stateStore.load("c1");
    await w.stateStore.save({
      ...state,
      forensicTimeline: state.forensicTimeline.map((e) =>
        e.id === "up"
          ? { ...e, severity: "Info" as const, description: `${e.description} [lab-setup: synthetic]` }
          : e,
      ),
    });
  };

  it("notes an older row that only a settle step rewrote, before demote removes it", async () => {
    const w = await world([upload]);
    let early: Parameters<typeof settleScope>[2] | undefined;
    const rewrite = lower(w);
    await importRows(
      w,
      [signIn],
      {
        // The settle's own scope, read before the step rewrites the row, does not list it.
        autoTagImported: async () => {
          expect((await settleScope(w.stateStore, "c1", early!)).touchedRowIds).toEqual([]);
          await rewrite();
        },
        demoteForensic: async () => {
          const state = await w.stateStore.load("c1");
          const removed = state.forensicTimeline.filter((e) => e.severity === "Info");
          await w.stateStore.save({
            ...state,
            forensicTimeline: state.forensicTimeline.filter((e) => e.severity !== "Info"),
          });
          return removed;
        },
      },
      async (baseline) => void (early = baseline),
    );
    expect(await w.forensic("up")).toBeUndefined();
    expect((await w.copy("up")).description).toBe(`${upload.description} [lab-setup: synthetic]`);
  });
});

describe("a note is not part of a super-timeline row's identity (#4086)", () => {
  const NOTE = ' [look-alike account: "jsm1th" resembles [jsmith]]';
  const noted = (id: string) => ({ ...upload, id, description: upload.description + NOTE });
  const raw = (id: string) => ({ ...upload, id });

  it("adds no copy when a noted row's raw record is imported again, or the other way round", async () => {
    const a = await world([raw("a")]);
    await a.superTimelineStore.rehome("c1", [noted("a")]);
    expect(await a.superTimelineStore.append("c1", [raw("b")])).toBe(0);
    const b = await world([raw("a")]);
    expect(await b.superTimelineStore.append("c1", [noted("b")])).toBe(0);
  });

  it("rekeys a noted row stored under the old key", async () => {
    const w = await world([noted("a")]);
    const db = new DatabaseSync(join(w.cases.stateDir("c1"), INVESTIGATION_DB_FILENAME));
    db.prepare("UPDATE entities SET content_key=? WHERE kind='superTimeline' AND entity_id='a'").run(
      `${upload.timestamp} ${upload.description}${NOTE} ws-lab-07`,
    );
    db.prepare("DELETE FROM storage_meta WHERE key='super_note_keys'").run();
    db.close();
    expect(await w.superTimelineStore.append("c1", [raw("b")])).toBe(0);
  });

  it("adds no row when an import with a settle-step note is undone and imported again", async () => {
    const w = await world([signIn]);
    const step = await undoable(w, await importRows(w, [created]));
    const count = await w.superCount();
    await step(applyUndo);
    await importRows(w, [{ ...created, id: "again" }]);
    expect(await w.superCount()).toBe(count);
  });

  const stripper = () =>
    runInNewContext(`${SUPER_KEY_WORKER_SOURCE}; superWithoutNotes`) as (text: string) => string;

  it("strips in the worker the keyless notes at the end of a text", () => {
    const superWithoutNotes = stripper();
    for (const name of DERIVED_NOTE_NAMES) {
      const text = `base [risk: high] [${name}: a [b] c]`;
      // Written at import, so part of the row's own text.
      const keyed = ["host source", "Azure command", "Azure role grant"].includes(name);
      const expected = keyed ? text : "base [risk: high]";
      expect(superWithoutNotes(text), name).toBe(expected);
      expect(superWithoutNotes(`base [${name}: a] tail`), name).toBe(`base [${name}: a] tail`);
    }
    expect(superWithoutNotes("base [build-time: cut off")).toBe("base [build-time: cut off");
  });

  it("reads past the product's own suffixes and keeps them", () => {
    const superWithoutNotes = stripper();
    for (const suffix of [
      "[host source: folder name]",
      "[DFIR collector footprint — spawned by the Velociraptor client]",
      "[first-party update traffic — vendor]",
      "[generic Sysmon alert — registry]",
      "[event identifier shared by records with different facts]",
    ])
      expect(superWithoutNotes(`base [build-time: x] ${suffix} [lab-setup: y]`)).toBe(`base ${suffix}`);
  });

  // THOR writes its message as it is, so note-shaped source text reaches the raw record.
  const thor = (value: number) => {
    const [event] = parseThorReport(
      JSON.stringify({
        time: "2026-06-02T03:00:00Z",
        hostname: "ws-lab-07",
        level: "Alert",
        module: "Filescan",
        message: `step [build-time: ${value}] done`,
      }),
    ).events;
    return row(`t${value}`, { description: event.description });
  };

  it("keeps two source rows that differ only in note-like text in the middle", async () => {
    expect(thor(10).description).toContain("[build-time: 10] done");
    const w = await world([thor(10)]);
    expect(await w.superTimelineStore.append("c1", [thor(11)])).toBe(1);
    // ... and after a rekey of the stored rows.
    const db = new DatabaseSync(join(w.cases.stateDir("c1"), INVESTIGATION_DB_FILENAME));
    db.prepare("DELETE FROM storage_meta WHERE key='super_note_keys'").run();
    db.close();
    expect(await w.superTimelineStore.append("c1", [thor(12)])).toBe(1);
    expect(
      await w.superTimelineStore.append(
        "c1",
        [thor(10), thor(11)].map((e) => ({ ...e, id: `${e.id}b` })),
      ),
    ).toBe(0);
  });

  it("leaves note-like source text in place when a rule notes the row", async () => {
    const w = await world([thor(10)]);
    const description = `${thor(10).description} [lab-setup: synthetic]`;
    await restateAiReadingRows(w.superTimelineStore, "c1", [{ ...thor(10), description }]);
    expect((await w.copy("t10")).description).toBe(description);
    expect(await w.superTimelineStore.append("c1", [{ ...thor(10), id: "again" }])).toBe(0);
    expect(await w.superTimelineStore.append("c1", [thor(11)])).toBe(1);
    // ... and a withdrawn note leaves the source's words alone.
    await restateAiReadingRows(w.superTimelineStore, "c1", [thor(10)]);
    expect((await w.copy("t10")).description).toBe(thor(10).description);
  });

  it("keys out every note the restate can write", () => {
    for (const name of SUPER_RESTATED_NOTE_NAMES) expect(SUPER_KEYLESS_NOTE_NAMES).toContain(name);
  });
});
