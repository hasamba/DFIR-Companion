import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  emptyState,
  type ForensicEvent,
  type InvestigationQuestion,
  type InvestigationState,
} from "../../src/analysis/stateTypes.js";
import { applyRedo, applyUndo, deltaCheckpoint, emptyUndoStack } from "../../src/analysis/importUndo.js";
import { keepAnalystEdits } from "../../src/analysis/importUndoKeepAnalyst.js";
import { editAnalystText, mergeAnalystText } from "../../src/analysis/analystEdits.js";
import { editAnalystAnswer } from "../../src/analysis/timeline/analystQuestions.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { captureImportBaseline, releaseImportBaseline } from "../../src/analysis/importBaseline.js";
import { restoreImportBaseline } from "../../src/analysis/importUndoRows.js";

// #3352: Undo of an import keeps an Attack Path, Narrative or key-question answer the analyst wrote
// during or after the import (its #3215 mark differs from the checkpoint's), and still reverts the
// unmarked AI text of the synthesis that ran after the import.

const BEFORE_EDIT = "2026-12-01T09:00:00.000Z";
const DURING = "2026-12-01T10:00:00.000Z";
const AFTER = "2026-12-01T11:00:00.000Z";

const ev = (id: string): ForensicEvent => ({
  id,
  timestamp: "2026-01-01T00:00:00Z",
  description: id,
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});

const q = (id: string, answer: string, over: Partial<InvestigationQuestion> = {}): InvestigationQuestion => ({
  id,
  question: `question ${id}?`,
  status: "answered",
  answer,
  pointer: "",
  ...over,
});

function pre(over: Partial<InvestigationState> = {}): InvestigationState {
  return {
    ...emptyState("c1"),
    forensicTimeline: [ev("a")],
    attackerPath: "pre AI path",
    narrativeTimeline: "pre AI story",
    lastSummary: "pre summary",
    keyQuestions: [q("q1", "pre AI answer 1"), q("q2", "pre AI answer 2")],
    ...over,
  };
}

/** The import: one new row. The checkpoint is pushed here, before the synthesis. */
const imported = (s: InvestigationState): InvestigationState => ({
  ...s,
  forensicTimeline: [...s.forensicTimeline, ev("imported")],
});

/** The synthesis after the import: new AI text everywhere it may write. */
function synthesized(s: InvestigationState): InvestigationState {
  const text = mergeAnalystText(s, { attackerPath: "post AI path", narrativeTimeline: "post AI story" });
  return {
    ...s,
    ...text,
    lastSummary: "post summary",
    keyQuestions: s.keyQuestions.map((k) =>
      k.analystEdit
        ? {
            ...k,
            analystEdit: {
              ...k.analystEdit,
              aiVersion: { status: "partial", answer: `post AI for ${k.id}`, pointer: "" },
            },
          }
        : { ...k, answer: `post AI for ${k.id}` },
    ),
  };
}

function undoOnce(before: InvestigationState, afterImport: InvestigationState, now: InvestigationState) {
  const stack = {
    ...emptyUndoStack(),
    undo: [deltaCheckpoint("thor (x.json)", DURING, before, afterImport)],
  };
  const step = applyUndo(stack, now);
  if (!step) throw new Error("nothing to undo");
  return step;
}

describe("keepAnalystEdits (#3352)", () => {
  it("keeps an Attack Path the analyst saved during the import, and reverts the unmarked AI fields", () => {
    const before = pre();
    // The edit lands inside the import section: the checkpoint's "after" already holds it.
    const afterImport = editAnalystText(imported(before), "attackerPath", "analyst path", "alice", DURING);
    const now = synthesized(afterImport);
    const { restore } = undoOnce(before, afterImport, now);
    expect(restore.attackerPath).toBe("analyst path");
    expect(restore.analystEdits?.attackerPath).toEqual({ editedAt: DURING, editedBy: "alice" });
    // Undo still takes back the import's row and the post-import synthesis.
    expect(restore.forensicTimeline.map((e) => e.id)).toEqual(["a"]);
    expect(restore.lastSummary).toBe("pre summary");
    expect(restore.narrativeTimeline).toBe("pre AI story");
    expect(restore.keyQuestions.map((k) => k.answer)).toEqual(["pre AI answer 1", "pre AI answer 2"]);
  });

  it("keeps a Narrative the analyst saved after the import", () => {
    const before = pre();
    const afterImport = imported(before);
    const now = synthesized(
      editAnalystText(synthesized(afterImport), "narrativeTimeline", "analyst story", "bob", AFTER),
    );
    const { restore } = undoOnce(before, afterImport, now);
    expect(restore.narrativeTimeline).toBe("analyst story");
    expect(restore.analystEdits?.narrativeTimeline).toEqual({ editedAt: AFTER, editedBy: "bob" });
    expect(restore.attackerPath).toBe("pre AI path");
    expect(restore.analystEdits?.attackerPath).toBeUndefined();
  });

  it("keeps one key-question answer the analyst wrote and reverts the other question's AI answer", () => {
    const before = pre();
    const afterImport = imported(before);
    const edited = {
      ...synthesized(afterImport),
      keyQuestions: editAnalystAnswer(
        synthesized(afterImport).keyQuestions,
        "q2",
        { answer: "analyst answer 2", status: "partial" },
        "carol",
        AFTER,
      ),
    };
    const { restore } = undoOnce(before, afterImport, synthesized(edited));
    const [q1, q2] = restore.keyQuestions;
    expect(q1).toEqual(before.keyQuestions[0]);
    expect(q2).toMatchObject({ id: "q2", answer: "analyst answer 2", status: "partial", pinned: true });
    expect(q2.analystEdit).toEqual({ editedAt: AFTER, editedBy: "carol" });
  });

  it("keeps an analyst-answered question the checkpoint did not have, after the questions it had", () => {
    const before = pre();
    const afterImport = imported(before);
    const added = { ...afterImport, keyQuestions: [...afterImport.keyQuestions, q("q3", "post AI q3")] };
    const now = {
      ...added,
      keyQuestions: editAnalystAnswer(added.keyQuestions, "q3", { answer: "analyst q3" }, "dan", AFTER),
    };
    const { restore } = undoOnce(before, afterImport, now);
    expect(restore.keyQuestions.map((k) => [k.id, k.answer])).toEqual([
      ["q1", "pre AI answer 1"],
      ["q2", "pre AI answer 2"],
      ["q3", "analyst q3"],
    ]);
  });

  it("still reverts unmarked AI text, and an AI version the analyst accepted after the import", () => {
    const before = pre({ analystEdits: { attackerPath: { editedAt: BEFORE_EDIT, editedBy: "alice" } } });
    const afterImport = imported(before);
    // Synthesis stores its path beside the analyst's; the analyst accepts it (the mark goes).
    const now = {
      ...synthesized(afterImport),
      attackerPath: "post AI path",
      analystEdits: undefined,
    };
    const { restore } = undoOnce(before, afterImport, now);
    expect(restore.attackerPath).toBe("pre AI path");
    expect(restore.analystEdits).toEqual({ attackerPath: { editedAt: BEFORE_EDIT, editedBy: "alice" } });
    expect(restore.narrativeTimeline).toBe("pre AI story");
  });

  it("restores a pre-import edit's stored mark when the synthesis only added an AI version to it", () => {
    const preMark = { editedAt: BEFORE_EDIT, editedBy: "alice", aiVersion: "older AI path" };
    const before = pre({ attackerPath: "analyst path", analystEdits: { attackerPath: preMark } });
    const afterImport = imported(before);
    const now = synthesized(afterImport);
    expect(now.analystEdits?.attackerPath?.aiVersion).toBe("post AI path");
    const { restore } = undoOnce(before, afterImport, now);
    expect(restore.attackerPath).toBe("analyst path");
    expect(restore.analystEdits?.attackerPath).toEqual(preMark);
  });

  it("drops the AI version on a kept mark: it came from the synthesis Undo reverts", () => {
    const before = pre();
    const afterImport = imported(before);
    const edited = editAnalystText(afterImport, "attackerPath", "analyst path", "alice", AFTER);
    const withQ = {
      ...edited,
      keyQuestions: editAnalystAnswer(edited.keyQuestions, "q1", { answer: "analyst 1" }, "alice", AFTER),
    };
    const now = synthesized(withQ);
    expect(now.analystEdits?.attackerPath?.aiVersion).toBe("post AI path");
    expect(now.keyQuestions[0].analystEdit?.aiVersion?.answer).toBe("post AI for q1");
    const { restore } = undoOnce(before, afterImport, now);
    expect(restore.analystEdits?.attackerPath).toEqual({ editedAt: AFTER, editedBy: "alice" });
    expect(restore.keyQuestions[0].analystEdit).toEqual({ editedAt: AFTER, editedBy: "alice" });
  });

  it("Redo after the Undo gives back the post-import state, analyst text and AI version included", () => {
    const before = pre();
    const afterImport = imported(before);
    const now = synthesized(editAnalystText(afterImport, "attackerPath", "analyst path", "alice", AFTER));
    const undone = undoOnce(before, afterImport, now);
    const redone = applyRedo(undone.stack, undone.restore);
    expect(redone?.restore).toEqual(now);
  });

  it("Redo keeps an Attack Path and an answer the analyst saved between Undo and Redo (#3353)", () => {
    const LATER = "2026-12-01T12:00:00.000Z";
    const before = pre();
    const afterImport = imported(before);
    const undone = undoOnce(before, afterImport, synthesized(afterImport));
    const edited = editAnalystText(undone.restore, "attackerPath", "analyst path", "bob", LATER);
    const between = {
      ...edited,
      keyQuestions: editAnalystAnswer(edited.keyQuestions, "q1", { answer: "analyst 1" }, "bob", LATER),
    };
    const redone = applyRedo(undone.stack, between);
    if (!redone) throw new Error("nothing to redo");
    const r = redone.restore;
    expect(r.forensicTimeline.map((e) => e.id)).toEqual(["a", "imported"]);
    expect(r.lastSummary).toBe("post summary");
    expect(r.narrativeTimeline).toBe("post AI story");
    expect(r.attackerPath).toBe("analyst path");
    expect(r.analystEdits?.attackerPath).toEqual({ editedAt: LATER, editedBy: "bob" });
    expect(r.keyQuestions[0].answer).toBe("analyst 1");
    expect(r.keyQuestions[0].analystEdit).toEqual({ editedAt: LATER, editedBy: "bob" });
    expect(r.keyQuestions[1].answer).toBe("post AI for q2");
    const again = applyUndo(redone.stack, r);
    expect(again?.restore.attackerPath).toBe("analyst path");
  });

  it("keeps analyst text over a legacy full-state checkpoint too", () => {
    const before = pre();
    const now = editAnalystText(
      synthesized(imported(before)),
      "attackerPath",
      "analyst path",
      "alice",
      AFTER,
    );
    const step = applyUndo({ undo: [{ label: "old", at: DURING, state: before }], redo: [] }, now);
    expect(step?.restore.attackerPath).toBe("analyst path");
    expect(step?.restore.lastSummary).toBe("pre summary");
    expect(before.attackerPath).toBe("pre AI path");
  });

  it("returns the restored state itself when nothing is kept, and never mutates its inputs", () => {
    const restored = pre();
    const current = synthesized(imported(pre()));
    expect(keepAnalystEdits(restored, current, { state: restored })).toBe(restored);
    const edited = editAnalystText(current, "attackerPath", "analyst path", "alice", AFTER);
    const frozen = JSON.stringify([restored, edited]);
    expect(keepAnalystEdits(restored, edited, { state: restored }).attackerPath).toBe("analyst path");
    expect(JSON.stringify([restored, edited])).toBe(frozen);
  });
});

describe("restoreImportBaseline keeps analyst edits (#3352, the Sigma re-grade rollback)", () => {
  it("rolls the section back but keeps the analyst text saved inside it", async () => {
    const store = new StateStore(new CaseStore(await mkdtemp(join(tmpdir(), "dfir-3352-rollback-"))));
    await store.save(pre());
    const baseline = await captureImportBaseline(store, "c1");
    try {
      const inside = await store.load("c1");
      const edited = editAnalystText(inside, "narrativeTimeline", "analyst story", "erin", DURING);
      await store.save({ ...imported(edited), lastSummary: "half-done regrade" });
      expect(await restoreImportBaseline(store, baseline)).toBe(true);
    } finally {
      await releaseImportBaseline(store, baseline);
    }
    const back = await store.load("c1");
    expect(back.forensicTimeline.map((e) => e.id)).toEqual(["a"]);
    expect(back.lastSummary).toBe("pre summary");
    expect(back.narrativeTimeline).toBe("analyst story");
    expect(back.analystEdits?.narrativeTimeline).toEqual({ editedAt: DURING, editedBy: "erin" });
  });
});
