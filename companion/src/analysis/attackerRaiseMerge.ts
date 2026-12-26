// Merging what a MODEL or an MCP agent wrote into a case that holds attacker-address raises (#4029).
//
// Both read rows as the analyst sees them: High, with the raise's note. What they send back about such a
// row may be that same reading, not a new judgement, so before the merge:
//   - the note text goes from every description they send;
//   - a restated High becomes the row's own grade again. A model restates what it was shown, so any High on
//     a raised row counts. An agent makes attributed edits, so only one that repeats the note counts: a
//     High without it is a real change, and it stays after the label is removed;
//   - `canonical.labelAddresses` is dropped: only an importer says which address a row holds. So is
//     `canonical.webTransferJoin` (#4172): request IDs a client made up could fold an evidence row away.
// These writes have no import settle behind them, so the labels are applied to the merged case here.
// A deterministic importer never saw the raise: its High is its own, and it does not pass through here.

import {
  ATTACKER_ADDRESS_MARKER,
  attackerAddresses,
  reconcileRaise,
  stripAttackerNotes,
  type AttackerLabels,
} from "./attackerAddressRaise.js";
import type { AnalysisDelta } from "./responseSchema.js";
import type { ForensicEvent, InvestigationState, Severity } from "./stateTypes.js";

export interface AttackerLabelReader {
  load(caseId: string): Promise<AttackerLabels>;
}

export type DeltaAuthor = "model" | "agent";

const NOTE_GRADE = /\[attacker address: raised from (Low|Medium):/;
const gradeInNote = (text: string): Severity | undefined =>
  NOTE_GRADE.exec(text)?.[1] as Severity | undefined;

/** The delta without anything it only repeats from the raise. The same object when there is nothing. */
export function withoutEchoedRaise(
  delta: AnalysisDelta,
  stored: readonly ForensicEvent[],
  author: DeltaAuthor,
): AnalysisDelta {
  if (!delta.forensicEvents?.length) return delta;
  const raised = new Map(stored.flatMap((e) => (e.attackerRaise ? [[e.id, e.attackerRaise.from]] : [])));
  const forensicEvents = delta.forensicEvents.map((e) => {
    const quotes = e.description.includes(ATTACKER_ADDRESS_MARKER);
    // A copy of a raised row under a new id says its own grade in the note it copied.
    const from = raised.get(e.id) ?? (quotes ? gradeInNote(e.description) : undefined);
    const echo = !!from && e.severity === "High" && (author === "model" || quotes);
    if (!quotes && !echo && !e.canonical?.labelAddresses && !e.canonical?.webTransferJoin) return e;
    const { labelAddresses: _importersOnly, webTransferJoin: _alsoTheirs, ...canonical } = e.canonical ?? {};
    return {
      ...e,
      ...(echo ? { severity: from } : {}),
      description: stripAttackerNotes(e.description),
      ...(e.canonical ? { canonical } : {}),
    } as typeof e;
  });
  return { ...delta, forensicEvents };
}

/**
 * The labelled addresses, or null when the label file cannot be read. Null is not "no labels": read that
 * way it would lower every raised row of the case, so callers then leave every raise as it is.
 */
export async function readAttackerAddresses(
  labels: AttackerLabelReader | undefined,
  caseId: string,
  warn: (message: string) => void = (m) => console.warn(m),
): Promise<ReadonlySet<string> | null> {
  if (!labels) return null;
  try {
    return attackerAddresses(await labels.load(caseId));
  } catch (err) {
    warn(
      `[attacker-address] ${caseId}: the IOC labels could not be read, no grade changed: ${(err as Error).message}`,
    );
    return null;
  }
}

/** The whole timeline as the labels want it; a row the content tagger has not graded yet waits (#2891). */
export function reconcileRaises(
  events: readonly ForensicEvent[],
  addresses: ReadonlySet<string>,
): ForensicEvent[] {
  return events.map((e) => (e.gradePending && !e.attackerRaise ? e : reconcileRaise(e, addresses)));
}

/** `state` with the case's labels applied, for a whole-case writer about to save it. */
export async function withCaseRaises(
  labels: AttackerLabelReader | undefined,
  state: InvestigationState,
): Promise<InvestigationState> {
  const addresses = await readAttackerAddresses(labels, state.caseId);
  if (!addresses) return state;
  const forensicTimeline = reconcileRaises(state.forensicTimeline, addresses);
  return forensicTimeline.some((e, i) => e !== state.forensicTimeline[i])
    ? { ...state, forensicTimeline }
    : state;
}

/** Merge a model's delta: without the echoes, then with the labels applied to what it produced. */
export async function mergeModelDelta(
  labels: AttackerLabelReader | undefined,
  state: InvestigationState,
  delta: AnalysisDelta,
  merge: (delta: AnalysisDelta) => Promise<InvestigationState>,
): Promise<InvestigationState> {
  return withCaseRaises(labels, await merge(withoutEchoedRaise(delta, state.forensicTimeline, "model")));
}
