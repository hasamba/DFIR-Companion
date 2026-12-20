import { randomUUID } from "node:crypto";
import { z } from "zod";
import type { NewActivityEntry } from "../../activityLog.js";
import type { WatsonChatStore } from "./chatStore.js";
import type { WatsonProposalAction } from "./proposalErrors.js";
import type { WatsonChat, WatsonProposal } from "./types.js";

// #3945: deciding a proposal saves its status, then writes the activity record in a separate step
// (and, from Telegram, a chat note after that). A hard stop between them lost the record. The decision
// now saves, with its status in the same chat write, a marker of what is still to be written. The live
// path clears it once written; the next start writes what a stop left (decisionRestore.ts).
// #3946: a CrowdStrike search, a Velociraptor launch and a round's own promotion write their record
// the same way, with the marker in the chat write that saves the action's outcome.

/** This process. A marker saved under it belongs to a decision still in flight here, never restored. */
export const WATSON_DECISION_BOOT = randomUUID();

/** The activity record a decision still has to write: the entry exactly as the live path writes it. */
export interface WatsonPendingRecord {
  action: WatsonProposalAction;
  detail: string;
  targetType: string;
  targetId: string;
  actor?: string;
  /** A launch whose outcome could not be confirmed is recorded as an error. */
  outcome?: "error";
  /** When the decision was saved; the record is written at or after it. */
  at: string;
  boot: string;
}

/** A Telegram decision's chat note still to write. Cleared in the same chat write that adds the note. */
export interface WatsonPendingNote {
  action: WatsonProposalAction;
  actor: string;
  at: string;
  boot: string;
}

const actionSchema = z.enum(["apply", "reject", "undo"]);

/** Named in the proposal schema (zod drops unnamed keys); a malformed marker reads as absent. */
export const pendingMarkerSchema = {
  pendingRecord: z
    .object({
      action: actionSchema,
      detail: z.string(),
      targetType: z.string(),
      targetId: z.string(),
      actor: z.string().optional(),
      outcome: z.literal("error").optional(),
      at: z.string(),
      boot: z.string(),
    })
    .optional()
    .catch(undefined),
  pendingNote: z
    .object({ action: actionSchema, actor: z.string(), at: z.string(), boot: z.string() })
    .optional()
    .catch(undefined),
};

/** A copy of `p` without the named marker. */
export function withoutMarker<T extends { pendingRecord?: unknown; pendingNote?: unknown }>(
  p: T,
  key: "pendingRecord" | "pendingNote",
): T {
  const { [key]: _gone, ...rest } = p;
  return rest as T;
}

/** The fields of a record, without when and by which process. */
export type WatsonRecordFields = Omit<WatsonPendingRecord, "at" | "boot">;

/** The marker for a record saved now, by this process. */
export const pendingRecordOf = (r: WatsonRecordFields): WatsonPendingRecord => ({
  ...r,
  at: new Date().toISOString(),
  boot: WATSON_DECISION_BOOT,
});

/** The activity entry for a record (live, or restored with `extra` on the detail). */
export function activityEntry(r: WatsonPendingRecord, extra = ""): NewActivityEntry {
  return {
    ...(r.actor ? { actor: r.actor } : {}),
    category: "ai",
    action: `watson.${r.action}`,
    detail: r.detail + extra,
    targetType: r.targetType,
    targetId: r.targetId,
    ...(r.outcome ? { outcome: r.outcome } : {}),
  };
}

export interface RecordWriteDeps {
  chatStore: Pick<WatsonChatStore, "update">;
  activity: { add(caseId: string, e: NewActivityEntry): Promise<unknown> };
}

/**
 * The live path: write the saved proposal's record, then drop its marker (only that record's — a later
 * one keeps its own). A failed write throws and leaves the marker for the next start. The chat after
 * the clear, or undefined when the clear failed (the next start then finds the record and clears it).
 */
export async function writePendingRecord(
  deps: RecordWriteDeps,
  caseId: string,
  p: Pick<WatsonProposal, "id" | "pendingRecord">,
): Promise<WatsonChat | undefined> {
  const r = p.pendingRecord;
  if (!r) return undefined;
  await deps.activity.add(caseId, activityEntry(r));
  return deps.chatStore
    .update(caseId, (c) => ({
      ...c,
      proposals: c.proposals.map((x) =>
        x.id === p.id && x.pendingRecord?.at === r.at ? withoutMarker(x, "pendingRecord") : x,
      ),
    }))
    .catch(() => undefined);
}
