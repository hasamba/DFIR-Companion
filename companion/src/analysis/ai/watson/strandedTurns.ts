import { WATSON_TURN_TEXT_MAX, type WatsonChatStore } from "./chatStore.js";
import { newWatsonId } from "./roundProposals.js";
import { type WatsonRunRegistry, watsonRuns } from "./runRegistry.js";
import type { WatsonTurn } from "./types.js";

// #3790: the analyst's turn is saved before the model call, and a normal round always ends with a
// Watson turn or an error note. A crash (kill -9) skips that, so the question sits unanswered and
// the chat looks idle. At startup no round can be live (the run registry is memory only), so an
// unanswered analyst turn is a lost answer: add one error note saying so. It is never re-asked on its
// own — that would be a paid call the analyst did not start. The sweep is fire-and-forget and the
// server may take a message while it runs, so a case with a live run or admission is left alone.
//
// #3938: the newest analyst turn is marked even when a later system note follows it (the question
// that was running), and a Telegram question that was accepted but whose round never started (a
// batch queued behind one round) is written into the chat with its note too.

export const WATSON_LOST_TO_RESTART_TEXT =
  "Watson's answer to this message was lost: the server stopped before it finished. Ask again to get an answer.";

/** A question the Telegram mirror accepted (#3938), for the sweep to write when the chat lacks it. */
export interface AcceptedQuestion {
  inboundId: string;
  text: string;
  actor: string;
  at: string;
}

type RunView = Pick<WatsonRunRegistry, "status" | "admitting">;

const live = (runs: RunView, caseId: string): boolean =>
  runs.status(caseId) !== null || runs.admitting(caseId) > 0;

/**
 * What ended the analyst turn at `i`: the first Watson reply or error note after it, before the next
 * analyst turn (rounds on a case run one at a time). undefined = the question was never answered.
 */
export function turnOutcome(turns: readonly WatsonTurn[], i: number): WatsonTurn | undefined {
  for (let j = i + 1; j < turns.length; j++) {
    const t = turns[j];
    if (t.role === "analyst") return undefined;
    if (t.role === "watson" || t.error) return t;
  }
  return undefined;
}

const lostNote = (): WatsonTurn => ({
  id: newWatsonId("wt"),
  at: new Date().toISOString(),
  role: "system",
  text: WATSON_LOST_TO_RESTART_TEXT,
  error: true,
});

/** The accepted questions the chat has no turn for, as analyst turns. */
function missingQuestions(turns: readonly WatsonTurn[], accepted: readonly AcceptedQuestion[]): WatsonTurn[] {
  const have = new Set(turns.map((t) => t.inboundId).filter((id): id is string => !!id));
  return accepted
    .filter((q) => !have.has(q.inboundId))
    .map((q) => ({
      id: newWatsonId("wt"),
      at: q.at,
      role: "analyst",
      text: q.text.slice(0, WATSON_TURN_TEXT_MAX),
      actor: q.actor,
      inboundId: q.inboundId,
    }));
}

/**
 * The turns with the lost-answer note added, and how many. A round saves its analyst turn only when it
 * starts and rounds on a case run one at a time, so a stop strands only the newest analyst turn (a
 * later system note may follow it); each accepted question the chat lacked is appended with its note.
 * Every write is at the end, so the history file and the Telegram mirror see it in chat order.
 */
function recovered(
  turns: readonly WatsonTurn[],
  accepted: readonly AcceptedQuestion[],
): { turns: WatsonTurn[]; added: number } {
  const last = turns.map((t) => t.role).lastIndexOf("analyst");
  const lastLost = last >= 0 && !turnOutcome(turns, last) ? [lostNote()] : [];
  const missing = missingQuestions(turns, accepted);
  const paired = missing.flatMap((q) => [q, lostNote()]);
  return { turns: [...turns, ...lastLost, ...paired], added: lastLost.length + missing.length };
}

/**
 * Adds the lost-answer note after the newest analyst turn when it has no answer, and writes each
 * accepted question the chat lacks with its note. Returns how many notes were added (0 = unchanged).
 */
export async function markLostAnswer(
  chatStore: WatsonChatStore,
  caseId: string,
  runs: RunView = watsonRuns,
  accepted: readonly AcceptedQuestion[] = [],
): Promise<number> {
  if (live(runs, caseId) || recovered((await chatStore.load(caseId)).turns, accepted).added === 0) return 0;
  let added = 0;
  await chatStore.update(caseId, (chat) => {
    // Checked again under the store's per-case lock: a second sweep adds no second note.
    if (live(runs, caseId)) return chat;
    const next = recovered(chat.turns, accepted);
    added = next.added;
    return added ? { ...chat, turns: next.turns } : chat;
  });
  return added;
}
