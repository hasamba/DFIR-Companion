// What a false-positive mark will change, worked out BEFORE it is saved (#3233). The mark route and the
// preview route both call planFalsePositiveCascade, so the preview names exactly the items the save
// changes: the same applyFalsePositive / reconsiderKeyQuestions / reconsiderNextSteps /
// reconsiderHypotheses rules (fpCascade.ts, hypothesis.ts) on the same marker set.
//
// `affected` is a per-item OUTCOME, not the rules' `changed` flags: those also fire for dead-link pruning,
// clearing an old stale badge, and re-badging a step an earlier mark already badged, none of which the
// analyst needs to confirm. A question is listed when it newly reopens (or, for an answer the analyst
// applied from Watson, when the recorded disagreement changes); a next step when it newly turns stale;
// a hypothesis when the save changes it at all (reconsiderHypotheses returns the same object when it
// leaves one alone, so reference inequality is exact and catches a reason-only change).
//
// `alsoReview` is information only: open hypotheses the save does NOT change that cite a finding THIS
// selection rejects (hypotheses link events and IOCs, not findings, so "cite" is a shared event, a shared
// IOC, or the finding id named in its text). Pure — no I/O.

import type { Finding, InvestigationQuestion, InvestigationState, NextStep } from "./stateTypes.js";
import { applyFalsePositive, falsePositiveEventIds, type FalsePositiveMarker } from "./falsePositive.js";
import {
  FP_RESET_POINTER,
  reconsiderKeyQuestions,
  reconsiderNextSteps,
  textMentionsFindingId,
} from "./fpCascade.js";
import { reconsiderHypotheses, type Hypothesis } from "./hypothesis.js";
import { isProtectedWatson } from "./timeline/watsonQuestions.js";

export type QuestionOutcome = "reopens" | "watson-disagreement";
export type HypothesisOutcome = "status-unknown" | "flagged";
export type CiteBasis = "shared-event" | "shared-ioc" | "names-finding";

export interface FpCascadeAffected {
  questions: { id: string; question: string; outcome: QuestionOutcome }[];
  nextSteps: { id: string; action: string }[];
  hypotheses: { id: string; title: string; outcome: HypothesisOutcome }[];
  alsoReview: { id: string; title: string; findingId: string; basis: CiteBasis }[];
}

export interface FpCascadePlan {
  keyQuestions: { questions: InvestigationQuestion[]; changed: boolean };
  nextSteps: { steps: NextStep[]; changed: boolean };
  hypotheses: { hypotheses: Hypothesis[]; changed: boolean };
  affected: FpCascadeAffected;
}

type IocLike = Pick<InvestigationState["iocs"][number], "id" | "value">;

/** The IOC ids whose value an IOC marker rejects (markers carry the value, hypotheses the id). */
export function fpIocIdsFor(iocs: readonly IocLike[], markers: readonly FalsePositiveMarker[]): Set<string> {
  const idByValue = new Map(iocs.map((i) => [i.value.trim().toLowerCase(), i.id] as const));
  return new Set(
    markers
      .filter((m) => m.kind === "ioc")
      .map((m) => idByValue.get(m.ref.trim().toLowerCase()))
      .filter((id): id is string => !!id),
  );
}

/** Current markers plus the ones about to be saved, by id (last wins) — what the save will hold. */
export function prospectiveMarkers(
  current: readonly FalsePositiveMarker[],
  added: readonly FalsePositiveMarker[],
): FalsePositiveMarker[] {
  return [...new Map([...current, ...added].map((m) => [m.id, m] as const)).values()];
}

const survivors = (state: InvestigationState, markers: FalsePositiveMarker[]): Set<string> =>
  new Set(applyFalsePositive(state, markers).findings.map((f) => f.id));

function questionOutcome(
  before: InvestigationQuestion,
  after: InvestigationQuestion,
): QuestionOutcome | null {
  if (before.analystEdit) return null; // #3215: the analyst's answer is never reset
  if (isProtectedWatson(before)) {
    const was = before.synthesisDisagrees;
    const now = after.synthesisDisagrees;
    if (!now || (was && was.status === now.status && was.answer === now.answer)) return null;
    return "watson-disagreement";
  }
  if (before.status !== "unknown" && after.status === "unknown" && after.pointer === FP_RESET_POINTER)
    return "reopens";
  return null;
}

function citeBasis(h: Hypothesis, f: Finding): CiteBasis | null {
  const events = new Set((f.relatedEventIds ?? []).map((id) => id.trim().toLowerCase()));
  if (h.relatedEventIds.some((id) => events.has(id.trim().toLowerCase()))) return "shared-event";
  const iocs = new Set(f.relatedIocs ?? []);
  if (h.relatedIocIds.some((id) => iocs.has(id))) return "shared-ioc";
  const text = [h.title, h.description, h.expectedOutcome, h.discriminator];
  if (text.some((t) => textMentionsFindingId(t, f.id))) return "names-finding";
  return null;
}

function alsoReviewFor(
  hypotheses: readonly Hypothesis[],
  changedIds: ReadonlySet<string>,
  newlyRejected: readonly Finding[],
): FpCascadeAffected["alsoReview"] {
  const out: FpCascadeAffected["alsoReview"] = [];
  for (const h of hypotheses) {
    if (h.status !== "open" || changedIds.has(h.id)) continue;
    for (const f of newlyRejected) {
      const basis = citeBasis(h, f);
      if (basis) {
        out.push({ id: h.id, title: h.title, findingId: f.id, basis });
        break; // one line per hypothesis: the first rejected finding it cites
      }
    }
  }
  return out;
}

/**
 * The cascade a save of `markers` (the FULL set the case will hold) runs on `state` and `hypotheses`,
 * plus what it changes. `priorMarkers` (the set before this selection) only scopes `alsoReview` to the
 * findings this selection newly rejects; the cascade itself always runs on the full set, as the save does.
 */
export function planFalsePositiveCascade(
  state: InvestigationState,
  markers: FalsePositiveMarker[],
  opts: { hypotheses?: readonly Hypothesis[]; priorMarkers?: FalsePositiveMarker[]; now?: string } = {},
): FpCascadePlan {
  const survivingFindingIds = survivors(state, markers);
  const priorFindingIds = state.findings.map((f) => f.id);
  const removedFindingIds = new Set(priorFindingIds.filter((id) => !survivingFindingIds.has(id)));
  const keyQuestions = reconsiderKeyQuestions(state.keyQuestions, {
    survivingFindingIds,
    priorFindingIds,
    staleReSynth: true,
  });
  const nextSteps = reconsiderNextSteps(state.nextSteps, { removedFindingIds, staleReSynth: true });
  const before = opts.hypotheses ?? [];
  const hypotheses = reconsiderHypotheses(
    before,
    { fpEventIds: falsePositiveEventIds(markers), fpIocIds: fpIocIdsFor(state.iocs, markers) },
    opts.now ?? new Date().toISOString(),
  );

  const questions = state.keyQuestions.flatMap((q, i) => {
    const outcome = questionOutcome(q, keyQuestions.questions[i]);
    return outcome ? [{ id: q.id, question: q.question, outcome }] : [];
  });
  const steps = state.nextSteps.flatMap((s, i) =>
    !s.staleReSynth && nextSteps.steps[i].staleReSynth ? [{ id: s.id, action: s.action }] : [],
  );
  const changedHyps = before.flatMap((h, i) => {
    const after = hypotheses.hypotheses[i];
    if (after === h) return [];
    const outcome: HypothesisOutcome = after.status !== h.status ? "status-unknown" : "flagged";
    return [{ id: h.id, title: h.title, outcome }];
  });
  const stillSurvivedBefore = survivors(state, opts.priorMarkers ?? []);
  const newlyRejected = state.findings.filter(
    (f) => removedFindingIds.has(f.id) && stillSurvivedBefore.has(f.id),
  );
  return {
    keyQuestions,
    nextSteps,
    hypotheses,
    affected: {
      questions,
      nextSteps: steps,
      hypotheses: changedHyps,
      alsoReview: alsoReviewFor(before, new Set(changedHyps.map((h) => h.id)), newlyRejected),
    },
  };
}
