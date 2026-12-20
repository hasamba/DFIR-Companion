import type { NewActivityEntry } from "../../activityLog.js";
import type { InvestigationState } from "../../stateTypes.js";
import { WATSON_DECISION_BOOT, withoutMarker, type WatsonPendingRecord } from "./decisionMarker.js";
import {
  WatsonProposalConflict,
  WatsonProposalNotFoundError,
  WatsonProposalStateError,
  type WatsonProposalAction,
} from "./proposalErrors.js";
import { deadEvidenceIds, rawEvidenceOf } from "./rawEvidence.js";
import { proposalTargetId, type WatsonChat, type WatsonProposal, type WatsonProposalKind } from "./types.js";
import { eventPromoteWriter } from "./writers/eventPromoteWriter.js";
import { findingWriter } from "./writers/findingWriter.js";
import { findingReviewWriter, reviewChange } from "./writers/findingReviewWriter.js";
import { nextStepWriter } from "./writers/nextStepWriter.js";
import { nextStepUpdateWriter, stepChange } from "./writers/nextStepUpdateWriter.js";
import { questionWriter } from "./writers/questionWriter.js";
import { reportTextWriter } from "./writers/reportTextWriter.js";
import { applyVeloLaunch, veloLaunchWriter } from "./writers/veloLaunchWriter.js";
import { applyCsSearch, csSearchWriter } from "./writers/csSearchWriter.js";
import type { WatsonTargetType, WatsonWriter, WriterDeps, WriterResult } from "./writers/writerTypes.js";

export {
  WatsonAnswerNotFoundError,
  WatsonProposalConflict,
  WatsonProposalNotFoundError,
  WatsonProposalStateError,
  type WatsonProposalAction,
  type WatsonProposalDeps,
} from "./proposalErrors.js";
export { nextQuestions } from "./writers/questionWriter.js";
export type { WatsonReportText, WriterDeps } from "./writers/writerTypes.js";

// The analyst's decision on one Watson proposal: apply it, reject it, or undo an applied one. The
// proposal status and the case write change together: the status check runs inside
// chatStore.update() (so two clicks cannot both apply), the case write in the kind's writer under
// the state lock (so it cannot race a synthesis save). Nesting order is always chat first, then
// state lock. A self-locking writer takes the lock itself.

const FROM: Record<WatsonProposalAction, WatsonProposal["status"]> = {
  apply: "pending",
  reject: "pending",
  undo: "applied",
};
const TO: Record<WatsonProposalAction, WatsonProposal["status"]> = {
  apply: "applied",
  reject: "rejected",
  undo: "undone",
};

// One writer per kind. A kind with no writer yet is refused, never silently marked applied.
const WRITERS: Partial<Record<WatsonProposalKind, WatsonWriter<WatsonProposal>>> = {
  question_update: questionWriter,
  question_new: questionWriter,
  finding_new: findingWriter,
  finding_update: findingWriter,
  next_step_new: nextStepWriter,
  next_step_update: nextStepUpdateWriter,
  finding_review: findingReviewWriter,
  report_text: reportTextWriter,
  event_promote: eventPromoteWriter,
  velo_launch: veloLaunchWriter,
  cs_search: csSearchWriter,
};

// The pasted file stays the evidence, so held rows an analyst undid may be applied again.
const REAPPLIABLE: ReadonlySet<WatsonProposalKind> = new Set<WatsonProposalKind>(["event_promote"]);
const allowed = (p: WatsonProposal, action: WatsonProposalAction, pendingOnly?: boolean): boolean =>
  p.status === FROM[action] ||
  (action === "apply" && !pendingOnly && p.status === "undone" && REAPPLIABLE.has(p.kind));

const STUCK_PROMOTION = "Press Apply to finish this promotion. Then you can use Undo";

/** How a caller other than an analyst's click applies: Auto mode (autoApply.ts). */
export interface WatsonApplyOptions {
  /** Appended to the activity entry's detail (who switched Auto on, and when). */
  detailSuffix?: string;
  /** Apply only a `pending` proposal: never redo a held promotion an analyst undid. */
  pendingOnly?: boolean;
  /** The analyst read a risky launch and accepts its risk (Task 9). Auto never sets it. */
  acceptRisk?: boolean;
  /** An Auto chain launch: refused under the chat lock once the analyst stopped the chain. */
  chained?: boolean;
  /**
   * #2712: a Telegram button press's authorization, re-run under the chat lock after the status check,
   * and again inside the writer's state lock right before the write. Throw to refuse; nothing is
   * written then.
   */
  authorize?: (p: WatsonProposal) => Promise<void>;
  /** #3945: a Telegram press. Its chat note is marked owed with the decision, so a stop cannot lose it. */
  telegramNote?: boolean;
}

const TARGET_TYPE: Record<WatsonProposalKind, WatsonTargetType> = {
  question_update: "question",
  question_new: "question",
  finding_new: "finding",
  finding_update: "finding",
  next_step_new: "next_step",
  next_step_update: "next_step",
  finding_review: "finding",
  report_text: "report",
  event_promote: "event",
  velo_launch: "hunt",
  cs_search: "hunt",
};

function describe(p: WatsonProposal): string {
  switch (p.kind) {
    case "question_new":
      return `new key question: ${p.after.question}`;
    case "question_update":
      return `key question answer: ${p.after.question}`;
    case "finding_new":
      return `new finding: ${p.after.title}`;
    case "finding_update":
      return `finding update: ${p.after.title}`;
    case "next_step_new":
      return `next step: ${p.after.action}`;
    case "next_step_update":
      return stepChange(p);
    case "finding_review":
      return reviewChange(p);
    case "report_text":
      return `report text (${p.field})`;
    case "event_promote":
      return p.source === "supertimeline"
        ? `promotion of ${p.events.length} super-timeline row(s) Watson cited`
        : `promotion of ${p.events.length} pasted row(s)`;
    case "velo_launch":
      return `Velociraptor ${p.mode}: ${p.title}`;
    case "cs_search":
      return `CrowdStrike NG-SIEM search: ${p.title}`;
  }
}

/** "Applied Watson's new finding: …" — the activity entry's text, and a Telegram decision's chat note. */
export function decisionDetail(action: WatsonProposalAction, p: WatsonProposal): string {
  const verb = { apply: "Applied", reject: "Rejected", undo: "Undid" }[action];
  const kept = action === "undo" && "keptEventIds" in p ? (p.keptEventIds?.length ?? 0) : 0;
  const note = kept ? `; kept ${kept} event${kept === 1 ? "" : "s"} other findings cite` : "";
  return `${verb} Watson's ${describe(p)}`.slice(0, 200) + note;
}

/**
 * D9b: an item resting on super-timeline rows Watson promoted is refused, nothing written, once one
 * of those rows is gone (its promotion was undone). Read under the state lock.
 */
async function checkRawEvidence(deps: WriterDeps, caseId: string, p: WatsonProposal): Promise<void> {
  const ids = rawEvidenceOf(p);
  if (!ids.length) return;
  const dead = await deps.stateLock.runExclusive(caseId, () => deadEvidenceIds(deps.stateStore, caseId, ids));
  if (dead.length) {
    throw new WatsonProposalConflict(
      `This proposal uses event ${dead[0]}. That event is no longer in the forensic timeline, because someone undid its promotion. Watson wrote nothing`,
    );
  }
}

async function runWriter(
  deps: WriterDeps,
  caseId: string,
  p: WatsonProposal,
  action: "apply" | "undo",
  actor?: string,
  authorize?: WatsonApplyOptions["authorize"],
): Promise<WriterResult<WatsonProposal>> {
  const writer = WRITERS[p.kind];
  if (!writer) throw new WatsonProposalConflict(`Watson cannot ${action} a ${p.kind} proposal yet`);
  // #2712: authorize again once the state lock is held — the press may have waited behind a synthesis
  // save, and a revocation in that time must still stop the write.
  const run = async () => {
    if (authorize) await authorize(p);
    return action === "apply" ? writer.apply(deps, caseId, p, actor) : writer.undo(deps, caseId, p);
  };
  return writer.selfLocking ? run() : deps.stateLock.runExclusive(caseId, run);
}

function decided(
  p: WatsonProposal,
  action: WatsonProposalAction,
  recorded: WatsonProposal | undefined,
  actor: string | undefined,
): WatsonProposal {
  const base = { ...(recorded ?? p), status: TO[action] };
  if (action !== "apply") return base;
  return { ...base, appliedAt: new Date().toISOString(), ...(actor ? { appliedBy: actor } : {}) };
}

export async function applyWatsonProposal(
  deps: WriterDeps,
  caseId: string,
  proposalId: string,
  action: WatsonProposalAction,
  actor?: string,
  opts: WatsonApplyOptions = {},
): Promise<{ chat: WatsonChat; state?: InvestigationState }> {
  // A launch saves twice around its external call (writers/veloLaunchWriter.ts); a proposal's kind
  // never changes, so reading it before the update is safe.
  if (action === "apply") {
    const found = (await deps.chatStore.load(caseId)).proposals.find((x) => x.id === proposalId);
    if (found?.kind === "velo_launch")
      return applyVeloLaunch(deps, caseId, proposalId, actor, {
        ...(opts.detailSuffix ? { auditSuffix: opts.detailSuffix } : {}),
        acceptRisk: opts.acceptRisk === true,
        chained: opts.chained === true,
      });
    if (found?.kind === "cs_search")
      return applyCsSearch(deps, caseId, proposalId, actor, {
        ...(opts.detailSuffix ? { auditSuffix: opts.detailSuffix } : {}),
      });
  }
  let state: InvestigationState | undefined;
  let done: WatsonProposal | undefined;
  const chat = await deps.chatStore.update(caseId, async (c) => {
    const p = c.proposals.find((x) => x.id === proposalId);
    if (!p) throw new WatsonProposalNotFoundError(proposalId);
    if (!allowed(p, action, opts.pendingOnly)) throw new WatsonProposalStateError(action, p.status);
    // Rejecting a stuck promotion would leave Watson's rows in the case with no record to undo them.
    if (action === "reject" && p.kind === "event_promote" && p.source === "supertimeline") {
      throw new WatsonProposalStateError(action, p.status, STUCK_PROMOTION);
    }
    if (opts.authorize) await opts.authorize(p);
    if (action === "apply") await checkRawEvidence(deps, caseId, p);
    const result = action === "reject" ? {} : await runWriter(deps, caseId, p, action, actor, opts.authorize);
    state = result.state;
    const next = withMarkers(decided(p, action, result.proposal, actor), action, actor, opts);
    done = next;
    return { ...c, proposals: c.proposals.map((x) => (x.id === proposalId ? next : x)) };
  });
  if (!done?.pendingRecord) return state ? { chat, state } : { chat };
  await deps.activity.add(caseId, activityEntry(done.pendingRecord));
  const cleared = await clearPendingRecord(deps, caseId, done).catch(() => chat);
  return state ? { chat: cleared, state } : { chat: cleared };
}

/** #3945: the decision saves what it still has to write, in the same chat write as its status. */
function withMarkers(
  p: WatsonProposal,
  action: WatsonProposalAction,
  actor: string | undefined,
  opts: WatsonApplyOptions,
): WatsonProposal {
  const at = new Date().toISOString();
  const boot = WATSON_DECISION_BOOT;
  const entry = activityFields(action, p, actor, opts.detailSuffix);
  return {
    ...p,
    pendingRecord: { ...entry, action, at, boot },
    ...(opts.telegramNote ? { pendingNote: { action, actor: actor ?? "", at, boot } } : {}),
  };
}

/** The record is written: drop its marker (only that decision's — a later one keeps its own). */
async function clearPendingRecord(
  deps: WriterDeps,
  caseId: string,
  done: WatsonProposal,
): Promise<WatsonChat> {
  const at = done.pendingRecord?.at;
  return deps.chatStore.update(caseId, (c) => ({
    ...c,
    proposals: c.proposals.map((x) =>
      x.id === done.id && x.pendingRecord?.at === at ? withoutMarker(x, "pendingRecord") : x,
    ),
  }));
}

function activityFields(
  action: WatsonProposalAction,
  p: WatsonProposal,
  actor?: string,
  suffix?: string,
): Omit<WatsonPendingRecord, "action" | "at" | "boot"> {
  return {
    ...(actor ? { actor } : {}),
    detail: decisionDetail(action, p) + (suffix ?? ""),
    targetType: TARGET_TYPE[p.kind],
    targetId: proposalTargetId(p),
  };
}

/** The activity entry for a decision's record (live, or restored with `extra` on the detail). */
export function activityEntry(r: WatsonPendingRecord, extra = ""): NewActivityEntry {
  return {
    ...(r.actor ? { actor: r.actor } : {}),
    category: "ai",
    action: `watson.${r.action}`,
    detail: r.detail + extra,
    targetType: r.targetType,
    targetId: r.targetId,
  };
}

/** The activity entry an analyst's decision writes; the round's own promotion writes the same one. */
export async function recordWatsonActivity(
  deps: Pick<WriterDeps, "activity">,
  caseId: string,
  action: WatsonProposalAction,
  p: WatsonProposal,
  actor?: string,
  suffix?: string,
): Promise<void> {
  await deps.activity.add(caseId, {
    ...activityFields(action, p, actor, suffix),
    category: "ai",
    action: `watson.${action}`,
  });
}
