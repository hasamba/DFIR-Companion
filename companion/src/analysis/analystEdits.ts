import type { AnalystEditMark, AnalystEditMarks, AnalystTextField } from "./analystEditTypes.js";
import type { InvestigationState } from "./stateTypes.js";

/**
 * Analyst edits to the Attack Path and the Narrative Timeline (#3215). See analystEditTypes.ts for
 * the model: the analyst's text sits in the ordinary field, and the mark keeps any later AI text
 * aside until the analyst accepts it. Every function here is pure and returns a new state.
 */

export const ANALYST_TEXT_FIELDS: readonly AnalystTextField[] = ["attackerPath", "narrativeTimeline"];

/** The analyst acted on a version of the section that is no longer the stored one. */
export class AnalystEditConflict extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AnalystEditConflict";
  }
}

type TextState = Pick<InvestigationState, AnalystTextField | "analystEdits">;

/** The marks with `field` set to `mark` (or removed), undefined when none remain. */
function withMark(
  marks: AnalystEditMarks | undefined,
  field: AnalystTextField,
  mark: AnalystEditMark | undefined,
): AnalystEditMarks | undefined {
  const { [field]: _old, ...rest } = marks ?? {};
  const next: AnalystEditMarks = mark ? { ...rest, [field]: mark } : rest;
  return Object.keys(next).length ? next : undefined;
}

function withMarks<T extends TextState>(state: T, marks: AnalystEditMarks | undefined): T {
  const { analystEdits: _old, ...rest } = state;
  return (marks ? { ...rest, analystEdits: marks } : rest) as T;
}

function markWithout(mark: AnalystEditMark): AnalystEditMark {
  const { aiVersion: _ai, ...rest } = mark;
  return rest;
}

/**
 * Save the analyst's text for `field`. `baseText`, when given, is the text the editor was opened
 * on: a save made from text that has since changed (a synthesis or another tab) is refused.
 */
export function editAnalystText<T extends TextState>(
  state: T,
  field: AnalystTextField,
  text: string,
  editedBy: string,
  editedAt: string,
  baseText?: string,
): T {
  if (baseText !== undefined && baseText !== state[field])
    throw new AnalystEditConflict(`The ${label(field)} changed after you opened the editor. Reload it.`);
  // A waiting AI version stays until the analyst picks Use AI version / Keep mine (#3848); saving
  // that same AI text settles it, as a synthesis writing the analyst's text does (mergeField).
  const ai = state.analystEdits?.[field]?.aiVersion;
  const keepAi = ai !== undefined && ai.trim() !== text.trim();
  const mark: AnalystEditMark = keepAi ? { editedAt, editedBy, aiVersion: ai } : { editedAt, editedBy };
  return withMarks({ ...state, [field]: text }, withMark(state.analystEdits, field, mark));
}

function pendingMark(state: TextState, field: AnalystTextField, expected: string): AnalystEditMark {
  const mark = state.analystEdits?.[field];
  if (!mark || mark.aiVersion === undefined)
    throw new AnalystEditConflict(`The ${label(field)} has no AI version waiting.`);
  if (mark.aiVersion !== expected)
    throw new AnalystEditConflict(`A newer AI version of the ${label(field)} arrived. Compare it again.`);
  return mark;
}

/** "Use AI version": the AI text replaces the analyst's, and the mark goes. */
export function acceptAiText<T extends TextState>(state: T, field: AnalystTextField, expected: string): T {
  const mark = pendingMark(state, field, expected);
  return withMarks({ ...state, [field]: mark.aiVersion }, withMark(state.analystEdits, field, undefined));
}

/** "Keep mine": the AI version is discarded, the analyst's text and mark stay. */
export function keepAnalystText<T extends TextState>(state: T, field: AnalystTextField, expected: string): T {
  const mark = pendingMark(state, field, expected);
  return withMarks(state, withMark(state.analystEdits, field, markWithout(mark)));
}

/**
 * One section against an AI run's text. Unmarked: a non-empty AI text replaces it (the merge rule
 * before #3215). Marked: the analyst's text stays; a different AI text is kept as `aiVersion`, the
 * same text clears it, and no text leaves the mark as it was.
 */
function mergeField(
  stored: string,
  mark: AnalystEditMark | undefined,
  incoming: string | undefined,
): { text: string; mark: AnalystEditMark | undefined } {
  const ai = incoming ?? "";
  if (!mark) return { text: ai.trim() ? ai : stored, mark };
  if (!ai.trim()) return { text: stored, mark };
  if (ai.trim() === stored.trim()) return { text: stored, mark: markWithout(mark) };
  return { text: stored, mark: { ...mark, aiVersion: ai } };
}

/** What an AI delta leaves for the editable sections (assembleMerge). */
export function mergeAnalystText(
  state: TextState,
  incoming: Partial<Record<AnalystTextField, string>>,
): TextState {
  let marks = state.analystEdits;
  const out: Partial<Record<AnalystTextField, string>> = {};
  for (const field of ANALYST_TEXT_FIELDS) {
    const merged = mergeField(state[field], state.analystEdits?.[field], incoming[field]);
    out[field] = merged.text;
    marks = withMark(marks, field, merged.mark);
  }
  const texts = out as Record<AnalystTextField, string>;
  return marks ? { ...texts, analystEdits: marks } : texts;
}

/** The Generate button's narrative: written as-is unless the analyst edited the narrative. */
export function withGeneratedNarrative<T extends TextState>(
  state: T,
  generated: string,
): { state: T; aiVersionPending: boolean } {
  if (!state.analystEdits?.narrativeTimeline)
    return { state: { ...state, narrativeTimeline: generated }, aiVersionPending: false };
  const merged = mergeField(state.narrativeTimeline, state.analystEdits.narrativeTimeline, generated);
  const next = withMarks(state, withMark(state.analystEdits, "narrativeTimeline", merged.mark));
  return { state: next, aiVersionPending: merged.mark?.aiVersion !== undefined && generated.trim() !== "" };
}

const sameMark = (a: AnalystEditMark | undefined, b: AnalystEditMark | undefined): boolean =>
  JSON.stringify(a ?? null) === JSON.stringify(b ?? null);

/**
 * The synthesis write's guard (persistSynthesis). `run` was derived from the snapshot `seen`; an
 * edit, accept or keep-mine that changed a section's mark while the model was thinking was never
 * seen by the run, so the store's text and mark win for that section.
 */
export function keepConcurrentAnalystText<T extends TextState>(
  run: T,
  latest: TextState,
  seen: TextState,
): T {
  let next = run;
  for (const field of ANALYST_TEXT_FIELDS) {
    const now = latest.analystEdits?.[field];
    if (sameMark(now, seen.analystEdits?.[field])) continue;
    next = withMarks({ ...next, [field]: latest[field] }, withMark(next.analystEdits, field, now));
  }
  return next;
}

function label(field: AnalystTextField): string {
  return field === "attackerPath" ? "Attack Path" : "Narrative Timeline";
}
