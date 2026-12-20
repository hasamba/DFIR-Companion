import type { WatsonChatStore } from "../analysis/ai/watson/chatStore.js";
import { type AcceptedQuestion, markLostAnswer } from "../analysis/ai/watson/strandedTurns.js";
import type { AcceptedInbound, WatsonMirrorStore } from "../integrations/telegram/watsonMirrorStore.js";

// #3938: Telegram questions accepted before a hard stop whose round never ended. The mirror saved
// each one before Telegram was told it was delivered; at startup each is written into its case's
// chat with the lost-answer note (never answered on its own — that is a paid call nobody started).

export type AcceptedQuestionSource = Pick<
  WatsonMirrorStore,
  "acceptedInbound" | "settleInbound" | "isClaimed"
>;

/** The records left by the previous process: one this process already took on runs its own round. */
export async function leftoverQuestions(
  source: AcceptedQuestionSource | undefined,
  log: (line: string) => void,
): Promise<AcceptedInbound[]> {
  if (!source) return [];
  try {
    return (await source.acceptedInbound()).filter((r) => !source.isClaimed(r.key));
  } catch (err) {
    log(`[watson] could not read accepted Telegram questions: ${(err as Error).message}`);
    return [];
  }
}

const asQuestion = (r: AcceptedInbound): AcceptedQuestion => ({
  inboundId: r.key,
  text: r.text,
  actor: r.actor,
  at: r.at,
});

/**
 * Marks every lost answer in one open case, writing its leftover questions first. Returns the notes
 * added and the records now in the chat, which the caller clears (a live case writes nothing yet).
 */
export async function markCaseLost(
  chatStore: WatsonChatStore,
  caseId: string,
  leftovers: readonly AcceptedInbound[],
  source?: AcceptedQuestionSource,
): Promise<{ notes: number; written: string[] }> {
  // Checked again per case: a redelivery this process took on meanwhile runs its own round.
  const mine = leftovers.filter((r) => r.caseId === caseId && !source?.isClaimed(r.key));
  const notes = await markLostAnswer(chatStore, caseId, undefined, mine.map(asQuestion));
  if (!mine.length) return { notes, written: [] };
  const inChat = new Set((await chatStore.load(caseId)).turns.map((t) => t.inboundId));
  return { notes, written: mine.filter((r) => inChat.has(r.key)).map((r) => r.key) };
}

/** Clears the records the sweep handled; a failure only means the next start looks at them again. */
export async function clearLeftovers(
  source: AcceptedQuestionSource | undefined,
  keys: readonly string[],
  log: (line: string) => void,
): Promise<void> {
  if (!source || !keys.length) return;
  await source
    .settleInbound(...keys)
    .catch((err: unknown) =>
      log(`[watson] could not clear accepted Telegram questions: ${(err as Error).message}`),
    );
}
