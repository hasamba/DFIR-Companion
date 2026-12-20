import type { ActivityLogEntry, ActivityLogStore } from "../../activityLog.js";
import type { WatsonChatStore } from "./chatStore.js";
import {
  activityEntry,
  WATSON_DECISION_BOOT,
  withoutMarker,
  type WatsonPendingRecord,
} from "./decisionMarker.js";
import type { WatsonProposalAction } from "./proposalErrors.js";
import { decisionDetail } from "./proposals.js";
import { newWatsonId } from "./roundProposals.js";
import type { WatsonChat, WatsonProposal, WatsonTurn } from "./types.js";

// #3945, at startup: a decision's marker (decisionMarker.ts) still in the chat means a hard stop came
// before its activity record or its Telegram chat note was written. Each is written once:
// - the record, unless the log already holds it (the stop came after the write, before the clear);
// - the note, in the same chat write that clears its marker, so it can never be written twice.
// A marker saved by this process is a decision still in flight here and is left alone.

/** "Applied Watson's …  from Telegram." — the chat note of a Telegram decision. */
export function telegramDecisionText(action: WatsonProposalAction, p: WatsonProposal): string {
  return `${decisionDetail(action, p)} from Telegram.`;
}

function noteTurn(action: WatsonProposalAction, p: WatsonProposal, actor: string): WatsonTurn {
  return {
    id: newWatsonId("wt"),
    at: new Date().toISOString(),
    role: "system",
    actor,
    text: telegramDecisionText(action, p),
  };
}

/** The live path: the Telegram decision's note, added in the chat write that clears its marker. */
export async function noteTelegramDecision(
  chatStore: Pick<WatsonChatStore, "update">,
  caseId: string,
  action: WatsonProposalAction,
  p: WatsonProposal,
  actor: string,
): Promise<WatsonChat> {
  const turn = noteTurn(action, p, actor);
  return chatStore.update(caseId, (c) => ({
    ...c,
    turns: [...c.turns, turn],
    proposals: c.proposals.map((x) => (x.id === p.id ? withoutMarker(x, "pendingNote") : x)),
  }));
}

/** The record was written: the same action and target, its detail, at or after the decision. */
const written = (log: readonly ActivityLogEntry[], r: WatsonPendingRecord): boolean =>
  log.some(
    (e) =>
      e.action === `watson.${r.action}` &&
      e.targetId === r.targetId &&
      e.detail.startsWith(r.detail) &&
      e.timestamp >= r.at,
  );

const restoredNote = (r: WatsonPendingRecord): string => ` (restored after a restart; decided ${r.at})`;

export interface DecisionRestoreDeps {
  chatStore: Pick<WatsonChatStore, "load" | "update">;
  activity: Pick<ActivityLogStore, "add" | "load">;
}

/**
 * Writes what a hard stop left of one case's decisions. Returns how many records and notes it wrote.
 * A case with no marker from an earlier process is read only.
 */
export async function restoreDecisionRecords(
  deps: DecisionRestoreDeps,
  caseId: string,
  boot: string = WATSON_DECISION_BOOT,
): Promise<{ records: number; notes: number }> {
  const left = (await deps.chatStore.load(caseId)).proposals.filter(
    (p) =>
      (p.pendingRecord && p.pendingRecord.boot !== boot) || (p.pendingNote && p.pendingNote.boot !== boot),
  );
  if (!left.length) return { records: 0, notes: 0 };
  const records = await writeRecords(deps, caseId, left, boot);
  const notes = left.some((p) => p.pendingNote) ? await writeNotes(deps.chatStore, caseId, boot) : 0;
  return { records, notes };
}

/** Each missing record written, then every handled record marker cleared in one chat write. */
async function writeRecords(
  deps: DecisionRestoreDeps,
  caseId: string,
  left: readonly WatsonProposal[],
  boot: string,
): Promise<number> {
  const owed = left.flatMap((p) =>
    p.pendingRecord && p.pendingRecord.boot !== boot ? [p.pendingRecord] : [],
  );
  if (!owed.length) return 0;
  const log = await deps.activity.load(caseId);
  let n = 0;
  for (const r of owed) {
    if (written(log, r)) continue;
    await deps.activity.add(caseId, activityEntry(r, restoredNote(r)));
    n++;
  }
  const handled = new Set(owed.map((r) => r.at + r.targetId));
  await deps.chatStore.update(caseId, (c) => ({
    ...c,
    proposals: c.proposals.map((x) =>
      x.pendingRecord && handled.has(x.pendingRecord.at + x.pendingRecord.targetId)
        ? withoutMarker(x, "pendingRecord")
        : x,
    ),
  }));
  return n;
}

/** Each owed note added in the chat write that clears its marker, so a stop cannot double it. */
async function writeNotes(
  chatStore: DecisionRestoreDeps["chatStore"],
  caseId: string,
  boot: string,
): Promise<number> {
  let n = 0;
  await chatStore.update(caseId, (c) => {
    const turns: WatsonTurn[] = [];
    const proposals = c.proposals.map((x) => {
      const note = x.pendingNote;
      if (!note || note.boot === boot) return x;
      turns.push(noteTurn(note.action, x, note.actor));
      return withoutMarker(x, "pendingNote");
    });
    n = turns.length;
    return n ? { ...c, turns: [...c.turns, ...turns], proposals } : c;
  });
  return n;
}
