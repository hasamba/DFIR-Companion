import type { InvestigationQuestion } from "../../../stateTypes.js";
import { sameAnswer } from "../../../timeline/watsonQuestions.js";
import { WatsonProposalConflict } from "../proposalErrors.js";
import type { WatsonQuestionProposal } from "../types.js";
import type { WatsonWriter, WriterDeps } from "./writerTypes.js";

// Phase 1's only write: a key question Watson answered or added. Overview only — a key-question
// edit never rewrites the forensic timeline.

const conflict = (questionId: string): WatsonProposalConflict =>
  new WatsonProposalConflict(`Key question ${questionId} changed after this proposal. Watson wrote nothing`);

/**
 * The question Watson writes: its answer, pinned, authored. Every annotation that belonged to the
 * OLD answer goes (disagreement, contradiction, stale flag, the findings it relied on, its collect
 * directive), also from a proposal saved before this rule, so none is shown against Watson's answer.
 */
function applied(after: InvestigationQuestion): InvestigationQuestion {
  const {
    synthesisDisagrees: _d,
    answeredBy: _a,
    contradicted: _c,
    staleReSynth: _s,
    relatedFindingIds: _r,
    collect: _k,
    analystEdit: _e, // #3215: the analyst chose Watson's answer over their own
    ...rest
  } = after;
  return { ...rest, pinned: true, author: "watson" };
}

/** Pure: the new key-question list, or a conflict when the stored question moved on. */
export function nextQuestions(
  questions: readonly InvestigationQuestion[],
  p: WatsonQuestionProposal,
  action: "apply" | "undo",
): InvestigationQuestion[] {
  const current = questions.find((q) => q.id === p.questionId);
  const expected = action === "apply" ? p.before : applied(p.after);
  // An analyst edit since the proposal (#3215) is a change too, even to the same text.
  const matches = expected
    ? !!current &&
      sameAnswer(current, expected) &&
      current.analystEdit?.editedAt === expected.analystEdit?.editedAt
    : !current;
  if (!matches) throw conflict(p.questionId);
  if (action === "apply") {
    const q = applied(p.after);
    return current ? questions.map((x) => (x.id === q.id ? q : x)) : [...questions, q];
  }
  // Undo: restore the question as it was when Watson proposed, or remove a question Watson added.
  return p.before
    ? questions.map((x) => (x.id === p.questionId ? (p.before as InvestigationQuestion) : x))
    : questions.filter((x) => x.id !== p.questionId);
}

/**
 * #3939: the question already holds exactly the answer this proposal writes, Watson's, with no
 * analyst edit, and no other applied proposal wrote that same answer — the same apply, cut short by a stop before
 * the chat mark. Apply completes it instead of refusing.
 */
async function writtenBefore(
  deps: WriterDeps,
  caseId: string,
  questions: readonly InvestigationQuestion[],
  p: WatsonQuestionProposal,
): Promise<boolean> {
  const current = questions.find((q) => q.id === p.questionId);
  if (!current || current.author !== "watson" || current.analystEdit) return false;
  if (!sameAnswer(current, applied(p.after))) return false;
  // A plain read: the dispatcher holds this case's chat update, which load() does not queue behind.
  const { proposals } = await deps.chatStore.load(caseId);
  return !proposals.some(
    (x) =>
      x.id !== p.id &&
      x.status === "applied" &&
      (x.kind === "question_new" || x.kind === "question_update") &&
      x.questionId === p.questionId &&
      sameAnswer(applied(x.after), current),
  );
}

function write(action: "apply" | "undo"): WatsonWriter<WatsonQuestionProposal>["apply"] {
  return async (deps, caseId, p) => {
    const loaded = await deps.stateStore.loadOverview(caseId);
    let keyQuestions: InvestigationQuestion[];
    try {
      keyQuestions = nextQuestions(loaded.keyQuestions, p, action);
    } catch (err) {
      const done =
        action === "apply" &&
        err instanceof WatsonProposalConflict &&
        (await writtenBefore(deps, caseId, loaded.keyQuestions, p));
      if (done) return { state: loaded };
      throw err;
    }
    const saved = { ...loaded, keyQuestions };
    await deps.stateStore.saveOverview(saved);
    return { state: saved };
  };
}

export const questionWriter: WatsonWriter<WatsonQuestionProposal> = {
  apply: write("apply"),
  undo: write("undo"),
};
