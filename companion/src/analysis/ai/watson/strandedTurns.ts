import type { WatsonChatStore } from "./chatStore.js";
import { newWatsonId } from "./roundProposals.js";
import { type WatsonRunRegistry, watsonRuns } from "./runRegistry.js";
import type { WatsonChat, WatsonTurn } from "./types.js";

// #3790: the analyst's turn is saved before the model call, and a normal round always ends with a
// Watson turn or an error note. A crash (kill -9) skips that, so the question sits unanswered and
// the chat looks idle. At startup no round can be live (the run registry is memory only), so a
// trailing analyst turn is a lost answer: add one error note saying so. It is never re-asked on its
// own — that would be a paid call the analyst did not start. The sweep is fire-and-forget and the
// server may take a message while it runs, so a case with a live run or admission is left alone.

export const WATSON_LOST_TO_RESTART_TEXT =
  "Watson's answer to this message was lost: the server stopped before it finished. Ask again to get an answer.";

type RunView = Pick<WatsonRunRegistry, "status" | "admitting">;

const endsUnanswered = (chat: WatsonChat): boolean => chat.turns.at(-1)?.role === "analyst";
const live = (runs: RunView, caseId: string): boolean =>
  runs.status(caseId) !== null || runs.admitting(caseId) > 0;

/** Adds the lost-answer note after a trailing analyst turn. True when a note was added. */
export async function markLostAnswer(
  chatStore: WatsonChatStore,
  caseId: string,
  runs: RunView = watsonRuns,
): Promise<boolean> {
  if (live(runs, caseId) || !endsUnanswered(await chatStore.load(caseId))) return false;
  let added = false;
  await chatStore.update(caseId, (chat) => {
    // Checked again under the store's per-case lock: a second sweep adds no second note.
    if (live(runs, caseId) || !endsUnanswered(chat)) return chat;
    added = true;
    const note: WatsonTurn = {
      id: newWatsonId("wt"),
      at: new Date().toISOString(),
      role: "system",
      text: WATSON_LOST_TO_RESTART_TEXT,
      error: true,
    };
    return { ...chat, turns: [...chat.turns, note] };
  });
  return added;
}
