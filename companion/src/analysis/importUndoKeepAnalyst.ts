import { isDeepStrictEqual } from "node:util";
import type { AnalystAnswerEdit, AnalystEditMark, AnalystEditMarks } from "./analystEditTypes.js";
import { ANALYST_TEXT_FIELDS } from "./analystEdits.js";
import type { StateDelta } from "./importUndoDelta.js";
import type { InvestigationQuestion, InvestigationState } from "./stateTypes.js";

/**
 * Undo of an import keeps the analyst's text (#3352).
 *
 * An import's undo checkpoint stores the before-value of every small field, so Undo also reverts
 * the synthesis that ran after the import (importUndoDelta.ts). Without this step it reverted an
 * Attack Path, a Narrative Timeline or a key-question answer the analyst wrote during or after the
 * import too.
 *
 * The rule: a section, or a key question by id, whose CURRENT analyst mark is a different edit
 * from the one the checkpoint stored (another `editedAt` / `editedBy`) was written after the
 * checkpoint's baseline, so it is not the import's to undo. Its current text and mark are kept.
 *  - No current mark (unmarked AI text, or an AI version the analyst accepted): restored as before.
 *  - The same edit as the stored one (an edit made before the import, which the post-import
 *    synthesis only gave an `aiVersion`): restored as before, with the mark as the checkpoint had it.
 *  - A kept mark loses its `aiVersion`: anything waiting there came from a synthesis after the
 *    baseline, which this Undo reverts, so "Use AI version" must not offer that reverted text.
 *  - A kept question loses its `contradicted` flag: it was computed against events the Undo may have
 *    taken back, and the next synthesis computes it again.
 *  - A kept question the restored list does not have is appended after the questions it has.
 *
 * The section marks are compared with the CHECKPOINT's (`from`), not with `restored.analystEdits`:
 * a delta whose pre-import state had no marks and whose post-import state had none either does not
 * touch the field, so `restored` still carries the current marks. A section not kept gets the
 * checkpoint's mark (or none), so a reverted text never keeps a mark made after the baseline.
 *
 * Used by Undo (importUndo.ts applyUndo), Redo (applyRedo, #3353: an edit saved between Undo and
 * Redo has a mark the redo entry does not hold) and the failed-action rollback (importUndoRows.ts
 * restoreImportBaseline). A Redo with no edit since the Undo puts the post-import state back as it was.
 * Pure: returns `restored` itself when nothing changes, and never changes its inputs.
 */
export function keepAnalystEdits(
  restored: InvestigationState,
  current: InvestigationState,
  from: UndoSource,
): InvestigationState {
  const texts = keepTexts(restored, current, storedMarks(from));
  const keyQuestions = keepQuestions(restored.keyQuestions ?? [], current.keyQuestions ?? []);
  if (!texts && !keyQuestions) return restored;
  const { analystEdits: _old, ...rest } = restored;
  const marks = texts ? texts.marks : restored.analystEdits;
  return {
    ...rest,
    ...(texts?.text ?? {}),
    ...(marks ? { analystEdits: marks } : {}),
    ...(keyQuestions ? { keyQuestions } : {}),
  };
}

/** What a checkpoint restores from: a legacy full state, or an inverse delta. */
export interface UndoSource {
  state?: InvestigationState;
  delta?: StateDelta;
}

/** The section marks of the state a checkpoint restores (none when it had none). */
function storedMarks(from: UndoSource): AnalystEditMarks | undefined {
  if (from.state) return from.state.analystEdits;
  return from.delta?.fields.analystEdits as AnalystEditMarks | undefined;
}

interface EditStamp {
  editedAt: string;
  editedBy: string;
}

/** A current mark that is not the stored edit: written after the checkpoint's baseline. */
function isNewerEdit(now: EditStamp | undefined, stored: EditStamp | undefined): now is EditStamp {
  if (!now) return false;
  return !stored || now.editedAt !== stored.editedAt || now.editedBy !== stored.editedBy;
}

function withoutAiVersion<T extends AnalystEditMark | AnalystAnswerEdit>(mark: T): T {
  const { aiVersion: _ai, ...rest } = mark;
  return rest as T;
}

interface KeptTexts {
  text: Partial<InvestigationState>;
  marks: AnalystEditMarks | undefined;
}

function keepTexts(
  restored: InvestigationState,
  current: InvestigationState,
  stored: AnalystEditMarks | undefined,
): KeptTexts | null {
  const text: Partial<InvestigationState> = {};
  const marks: AnalystEditMarks = {};
  for (const field of ANALYST_TEXT_FIELDS) {
    const now = current.analystEdits?.[field];
    const before = stored?.[field];
    if (isNewerEdit(now, before)) {
      text[field] = current[field];
      marks[field] = withoutAiVersion(now);
    } else if (before) marks[field] = before;
  }
  const next = Object.keys(marks).length ? marks : undefined;
  if (!Object.keys(text).length && isDeepStrictEqual(next, restored.analystEdits)) return null;
  return { text, marks: next };
}

function keptQuestion(q: InvestigationQuestion): InvestigationQuestion {
  const { contradicted: _c, analystEdit, ...rest } = q;
  return { ...rest, analystEdit: withoutAiVersion(analystEdit as AnalystAnswerEdit) };
}

function keepQuestions(
  restored: readonly InvestigationQuestion[],
  current: readonly InvestigationQuestion[],
): InvestigationQuestion[] | null {
  const storedById = new Map(restored.map((q) => [q.id, q]));
  const kept = new Map(
    current
      .filter((q) => isNewerEdit(q.analystEdit, storedById.get(q.id)?.analystEdit))
      .map((q) => [q.id, keptQuestion(q)]),
  );
  if (kept.size === 0) return null;
  const merged = restored.map((q) => kept.get(q.id) ?? q);
  const added = [...kept.values()].filter((q) => !storedById.has(q.id));
  return [...merged, ...added];
}
