import type { AiAnswerVersion, AnalystAnswerEdit } from "../analystEditTypes.js";
import { AnalystEditConflict } from "../analystEdits.js";
import type { InvestigationQuestion, QuestionStatus } from "../stateTypes.js";

/**
 * Analyst-written key-question answers (#3215).
 *
 * The analyst's answer and status sit in the question's ordinary fields, and `analystEdit` marks
 * them. Synthesis never overwrites a marked answer: `protectAnalystQuestion` keeps it and records
 * the run's different answer as `analystEdit.aiVersion`. It runs wherever Watson's protection runs
 * (keepWatsonAnswers, mergePinnedQuestions), and takes precedence over it. Pure functions only.
 */

export class QuestionNotFoundError extends Error {
  constructor(id: string) {
    super(`Key question ${id} not found`);
    this.name = "QuestionNotFoundError";
  }
}

export interface AnalystAnswerInput {
  answer: string;
  status?: QuestionStatus;
  /** The answer the editor was opened on; a save from an answer that has since changed is refused. */
  baseAnswer?: string;
}

/** The status and answer the analyst was shown for an AI version (accept / keep mine). */
export interface ShownAiAnswer {
  status: QuestionStatus;
  answer: string;
}

function replaceQuestion(
  questions: readonly InvestigationQuestion[],
  id: string,
  change: (q: InvestigationQuestion) => InvestigationQuestion,
): InvestigationQuestion[] {
  if (!questions.some((q) => q.id === id)) throw new QuestionNotFoundError(id);
  return questions.map((q) => (q.id === id ? change(q) : q));
}

/** Save the analyst's answer: pinned so no synthesis drops it, annotations of the old answer gone. */
export function editAnalystAnswer(
  questions: readonly InvestigationQuestion[],
  id: string,
  input: AnalystAnswerInput,
  editedBy: string,
  editedAt: string,
): InvestigationQuestion[] {
  return replaceQuestion(questions, id, (q) => {
    if (input.baseAnswer !== undefined && input.baseAnswer !== q.answer)
      throw new AnalystEditConflict(`Key question ${id} changed after you opened the editor. Reload it.`);
    const {
      synthesisDisagrees: _d,
      answeredBy: _a,
      staleReSynth: _s,
      contradicted: _c,
      analystEdit: _e,
      ...rest
    } = q;
    const status = input.status ?? q.status;
    // A waiting AI answer stays until the analyst picks Use AI version / Keep mine (#3848),
    // unless the saved answer and status are that AI answer.
    const ai = q.analystEdit?.aiVersion;
    const keepAi = ai !== undefined && (ai.status !== status || ai.answer.trim() !== input.answer.trim());
    return {
      ...rest,
      answer: input.answer,
      status,
      pinned: true,
      analystEdit: keepAi ? { editedAt, editedBy, aiVersion: ai } : { editedAt, editedBy },
    };
  });
}

function pendingVersion(q: InvestigationQuestion, shown: ShownAiAnswer): AiAnswerVersion {
  const ai = q.analystEdit?.aiVersion;
  if (!ai) throw new AnalystEditConflict(`Key question ${q.id} has no AI answer waiting.`);
  if (ai.status !== shown.status || ai.answer !== shown.answer)
    throw new AnalystEditConflict(`A newer AI answer for key question ${q.id} arrived. Compare it again.`);
  return ai;
}

/** "Use AI version": the AI answer replaces the analyst's, and the mark goes. */
export function acceptAiAnswer(
  questions: readonly InvestigationQuestion[],
  id: string,
  shown: ShownAiAnswer,
): InvestigationQuestion[] {
  return replaceQuestion(questions, id, (q) => {
    const ai = pendingVersion(q, shown);
    const { analystEdit: _e, collect: _k, relatedFindingIds: _r, contradicted: _c, ...rest } = q;
    return {
      ...rest,
      status: ai.status,
      answer: ai.answer,
      pointer: ai.pointer,
      ...(ai.collect ? { collect: ai.collect } : {}),
      ...(ai.relatedFindingIds?.length ? { relatedFindingIds: ai.relatedFindingIds } : {}),
      // A Watson question goes back to synthesis, or Watson's protection would claim the AI answer.
      ...(q.author === "watson" ? { answeredBy: "synthesis" as const } : {}),
    };
  });
}

/** "Keep mine": the AI answer is discarded; the analyst's answer and mark stay. */
export function keepAnalystAnswer(
  questions: readonly InvestigationQuestion[],
  id: string,
  shown: ShownAiAnswer,
): InvestigationQuestion[] {
  return replaceQuestion(questions, id, (q) => {
    pendingVersion(q, shown);
    const { aiVersion: _ai, ...mark } = q.analystEdit as AnalystAnswerEdit;
    return { ...q, analystEdit: mark };
  });
}

function versionOf(run: InvestigationQuestion): AiAnswerVersion {
  return {
    status: run.status,
    answer: run.answer,
    pointer: run.pointer,
    ...(run.collect ? { collect: run.collect } : {}),
    ...(run.relatedFindingIds?.length ? { relatedFindingIds: run.relatedFindingIds } : {}),
  };
}

/** The AI version a run's copy of the question stands for, against the analyst's question `a`. */
function aiVersionFrom(a: InvestigationQuestion, run: InvestigationQuestion): AiAnswerVersion | undefined {
  // A copy this function already produced carries the version it recorded (idempotent).
  if (run.analystEdit) return run.analystEdit.aiVersion;
  // A run with no answer has no opinion: whatever was waiting stays.
  if (run.status === "unknown" && !run.answer.trim()) return a.analystEdit?.aiVersion;
  const agrees = run.status === a.status && run.answer.trim() === a.answer.trim();
  return agrees ? undefined : versionOf(run);
}

/**
 * Analyst-edited question `a` against the run's copy `run` of the same id: the analyst's question,
 * status, answer and pointer stay; the run's different answer is recorded as the AI version.
 */
export function protectAnalystQuestion(
  a: InvestigationQuestion,
  run: InvestigationQuestion | undefined,
): InvestigationQuestion {
  if (!run || !a.analystEdit) return a;
  const aiVersion = aiVersionFrom(a, run);
  const { aiVersion: _old, ...mark } = a.analystEdit;
  const { contradicted: _c, staleReSynth: _s, relatedFindingIds: ownRelated, analystEdit: _e, ...own } = a;
  // Over a copy already protected, the deterministic passes after the pinned merge ran on the
  // analyst's answer: their contradiction flag and their pruned finding links belong to it.
  const protectedCopy = run.analystEdit !== undefined;
  const related = protectedCopy ? run.relatedFindingIds : ownRelated;
  return {
    ...own,
    pinned: true,
    ...(related?.length ? { relatedFindingIds: related } : {}),
    ...(protectedCopy && run.contradicted ? { contradicted: run.contradicted } : {}),
    analystEdit: aiVersion ? { ...mark, aiVersion } : mark,
  };
}

/** The same analyst edit: who, when, and the AI version waiting (a keep-mine changes only that). */
export function sameAnalystEdit(a: InvestigationQuestion, b: InvestigationQuestion): boolean {
  return JSON.stringify(a.analystEdit ?? null) === JSON.stringify(b.analystEdit ?? null);
}

/**
 * The analyst answers synthesis reads, for the skip-if-unchanged hash: an edit changes what the
 * model is told, so it must re-run. The AI version is the model's own output and is left out.
 * Empty when nothing is edited, so a case without edits keeps the hash it had.
 */
export function analystAnswerSignature(questions: readonly InvestigationQuestion[]): string {
  const edited = questions.filter((q) => q.analystEdit);
  return edited.length ? JSON.stringify(edited.map((q) => [q.id, q.status, q.answer])) : "";
}
