import { randomUUID } from "node:crypto";
import { z } from "zod";
import type { WatsonProposalAction } from "./proposalErrors.js";

// #3945: deciding a proposal saves its status, then writes the activity record in a separate step
// (and, from Telegram, a chat note after that). A hard stop between them lost the record. The decision
// now saves, with its status in the same chat write, a marker of what is still to be written. The live
// path clears it once written; the next start writes what a stop left (decisionRestore.ts).

/** This process. A marker saved under it belongs to a decision still in flight here, never restored. */
export const WATSON_DECISION_BOOT = randomUUID();

/** The activity record a decision still has to write: the entry exactly as the live path writes it. */
export interface WatsonPendingRecord {
  action: WatsonProposalAction;
  detail: string;
  targetType: string;
  targetId: string;
  actor?: string;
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
