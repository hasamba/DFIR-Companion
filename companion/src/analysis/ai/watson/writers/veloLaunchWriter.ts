import {
  WatsonChainStopped,
  WatsonLaunchUncertain,
  WatsonProposalConflict,
  WatsonProposalNotFoundError,
  WatsonProposalStateError,
  WatsonRiskNotAccepted,
} from "../proposalErrors.js";
import type { WatsonChat, WatsonProposal, WatsonVeloLaunchProposal } from "../types.js";
import { ALREADY_RAN, checkLaunch } from "../velo/launchCheck.js";
import { launchFingerprints } from "../velo/launchFingerprint.js";
import { clearInFlight, markInFlight } from "../velo/launchInFlight.js";
import type { VeloLaunchDeps, VeloLaunchOutcome, VeloLaunchRequest } from "../velo/launchTypes.js";
import { initialWatch } from "../velo/launchWatch.js";
import { loadVeloFleet } from "../velo/veloFleet.js";
import { steReason, steReasons } from "../velo/vqlReasonSte.js";
import { riskAcceptedText } from "../velo/vqlRiskClass.js";
import { pendingRecordOf, writePendingRecord } from "../decisionMarker.js";
import type { WatsonWriter, WriterDeps } from "./writerTypes.js";

// Applying a velo_launch proposal launches a Velociraptor hunt or collection through the existing
// deploy path, exactly once. The intent is saved BEFORE the external call (status `launching`, with
// the fingerprint keys it reserved) and the ids right AFTER it, in a second save. Between the two the
// chat is not locked, so the launch never holds up the panel. A failure known to come before the
// call returns the proposal to pending and releases its keys; anything else is `uncertain` and waits
// for the analyst (launchResolve.ts) — it is never retried automatically.
//
// A risky proposal (Task 9) launches only with the analyst's explicit acceptRisk, checked inside the
// first save before anything is marked or reserved, and only when the recheck finds no RISKY reason
// beyond the ones stored on the proposal. HARD reasons refuse always. The acceptance is saved on the
// launch intent (so every return to pending clears it) and copied onto `launched`.

export const UNDO_REFUSED = "you cannot undo a launched hunt";

/** In the writer table so undo is refused; apply goes through applyVeloLaunch (two saves). */
export const veloLaunchWriter: WatsonWriter<WatsonVeloLaunchProposal> = {
  selfLocking: true,
  apply: async () => {
    throw new WatsonProposalConflict("a Velociraptor launch is applied through applyVeloLaunch");
  },
  undo: async (_deps, _caseId, p) => {
    throw new WatsonProposalStateError("undo", p.status, UNDO_REFUSED);
  },
};

/** Statuses that mean this launch ran, is running or may have run. */
const LIVE: ReadonlySet<WatsonProposal["status"]> = new Set(["launching", "applied", "uncertain"]);

const keysOf = (p: WatsonVeloLaunchProposal): string[] => [p.fingerprint, ...p.fingerprints].filter(Boolean);

function sameLaunchLive(chat: WatsonChat, p: WatsonVeloLaunchProposal): boolean {
  const mine = new Set(keysOf(p));
  return chat.proposals.some(
    (x) =>
      x.id !== p.id && x.kind === "velo_launch" && LIVE.has(x.status) && keysOf(x).some((k) => mine.has(k)),
  );
}

function findLaunch(chat: WatsonChat, proposalId: string): WatsonVeloLaunchProposal {
  const p = chat.proposals.find((x) => x.id === proposalId);
  if (!p) throw new WatsonProposalNotFoundError(proposalId);
  if (p.kind !== "velo_launch")
    throw new WatsonProposalConflict("This is not a Velociraptor launch proposal");
  return p;
}

const replace = (chat: WatsonChat, next: WatsonProposal): WatsonChat => ({
  ...chat,
  proposals: chat.proposals.map((x) => (x.id === next.id ? next : x)),
});

/** A failed check in STE sentences, for the analyst (the raw reason is never shown). */
function refusalText(check: { reason: string; reasons?: string[] }): string {
  return check.reasons?.length
    ? `The safety check blocked it. ${steReasons(check.reasons)}`
    : steReason(check.reason);
}

/** RISKY reasons the recheck found that the proposal did not store (compared raw, never plain). */
function newRisks(p: WatsonVeloLaunchProposal, found: readonly string[] | undefined): string[] {
  const stored = new Set(p.risk?.checks ?? []);
  return (found ?? []).filter((r) => !stored.has(r));
}

/** Re-run every launch check against the current fleet and index; throws a conflict when one fails. */
async function recheck(
  v: VeloLaunchDeps,
  caseId: string,
  p: WatsonVeloLaunchProposal,
  acceptRisk: boolean,
): Promise<string[]> {
  const fleet = await loadVeloFleet(v.fleet, caseId);
  if (!fleet) throw new WatsonProposalConflict("this case has no Velociraptor server");
  const deployed = await v.fingerprints.load(caseId);
  const input = { vql: p.vql, mode: p.mode, ...(p.hostname ? { hostname: p.hostname } : {}) };
  const allowRisky = !!p.risk && acceptRisk;
  const ctx = { inventory: fleet.records, deployed, matchClient: v.matchClient, allowRisky };
  const check = checkLaunch(input, ctx);
  if (!check.ok) throw new WatsonProposalConflict(`Watson will not launch this. ${refusalText(check)}`);
  const added = newRisks(p, check.risky);
  if (added.length) {
    throw new WatsonProposalConflict(
      `Watson will not launch this. It has a risk that you did not approve. ${steReasons(added)}`,
    );
  }
  if (check.fingerprint !== p.fingerprint || (check.clientHost ?? "") !== (p.hostname ?? "")) {
    throw new WatsonProposalConflict("the launch no longer matches what Watson proposed");
  }
  return check.fingerprints;
}

/** The keys that must be ABSENT for this launch, checked inside the reservation: a collection of VQL
 * that already ran fleet-wide is a re-run on that host too (final review G5). */
const absentKeys = (p: WatsonVeloLaunchProposal): string[] =>
  p.mode === "collection" ? launchFingerprints(p.vql) : [];

/** Put a launching proposal back to pending (nothing ran). A failure is logged, never thrown. */
async function backToPending(deps: WriterDeps, v: VeloLaunchDeps, caseId: string, id: string): Promise<void> {
  try {
    await saveOutcome(deps, caseId, id, (s) => ({ ...s, status: "pending", launching: undefined }));
  } catch (err) {
    v.log?.(`[watson] returning a refused launch to pending failed: ${(err as Error).message}`);
  }
}

/**
 * Save #1: checks pass, status `launching` with the PLANNED keys and nothing reserved yet. Only
 * the caller that passed the status check marks the launch in flight (a losing double-click must
 * never clear the winner's mark, or its running launch would look stranded).
 */
async function saveLaunching(
  deps: WriterDeps,
  v: VeloLaunchDeps,
  caseId: string,
  id: string,
  by: string,
  acceptRisk: boolean,
  chained = false,
) {
  let saved: WatsonVeloLaunchProposal | undefined;
  let marked = false;
  try {
    await deps.chatStore.update(caseId, async (c) => {
      const p = findLaunch(c, id);
      if (p.status !== "pending") throw new WatsonProposalStateError("apply", p.status);
      // An Auto chain launch checks Stop chain under the same lock that saves the intent (autoChain.ts).
      if (chained && c.autoChainStopped) throw new WatsonChainStopped();
      if (p.risk && !acceptRisk) throw new WatsonRiskNotAccepted(p.risk.reasons, p.risk.display);
      if (sameLaunchLive(c, p)) throw new WatsonProposalConflict("the same launch already ran or runs now");
      const planned = await recheck(v, caseId, p, acceptRisk);
      markInFlight(caseId, id);
      marked = true;
      const at = new Date().toISOString();
      const accepted = p.risk ? { riskAccepted: { by, at, reasons: p.risk.reasons } } : {};
      const launching = { at, by, fingerprint: p.fingerprint, planned, reserved: [], ...accepted };
      saved = { ...p, status: "launching", launching };
      return replace(c, saved);
    });
  } catch (err) {
    if (marked) clearInFlight(caseId, id);
    throw err;
  }
  if (!saved?.launching?.planned) throw new WatsonProposalConflict("Watson could not save the launch intent");
  return saved;
}

/**
 * The launch intent, in an order a crash cannot strand (final review G5): save `launching` with
 * the planned keys FIRST, then reserve them, then record what was reserved. A refused reserve
 * returns the proposal to pending. A crash after the first save leaves a `launching` proposal the
 * boot sweep makes uncertain; with nothing recorded as reserved, a retry releases nothing (it never
 * removes a key it cannot prove it added).
 */
async function saveIntent(
  deps: WriterDeps,
  v: VeloLaunchDeps,
  caseId: string,
  id: string,
  who: { by: string; acceptRisk: boolean; chained?: boolean },
) {
  const launching = await saveLaunching(deps, v, caseId, id, who.by, who.acceptRisk, who.chained === true);
  const planned = launching.launching?.planned ?? [];
  let added: string[] = [];
  try {
    const r = await v.fingerprints.reserve(caseId, planned, absentKeys(launching));
    if (!r.ok) throw new WatsonProposalConflict(`Watson will not launch this. ${steReason(ALREADY_RAN)}`);
    added = r.added;
    const proposal = await saveReserved(deps, caseId, id, added);
    return { added, proposal };
  } catch (err) {
    clearInFlight(caseId, id);
    const released = added.length ? await releaseOrLog(v, caseId, added) : true; // no call was made
    if (released) await backToPending(deps, v, caseId, id);
    throw err; // the original error, even when the release failed too
  }
}

/** Save #1b: what the reservation added, so a retry may release exactly that. */
async function saveReserved(deps: WriterDeps, caseId: string, id: string, added: string[]) {
  let saved: WatsonVeloLaunchProposal | undefined;
  await saveOutcome(deps, caseId, id, (s) => {
    const base = s.launching ?? {
      at: new Date().toISOString(),
      by: "",
      fingerprint: s.fingerprint,
      reserved: [],
    };
    saved = { ...s, launching: { ...base, reserved: added } };
    return saved;
  });
  if (!saved) throw new WatsonProposalConflict("Watson could not save the launch intent");
  return saved;
}

/** Release keys this call reserved; a failure is logged, never thrown. True when released. */
async function releaseOrLog(v: VeloLaunchDeps, caseId: string, keys: string[]): Promise<boolean> {
  try {
    await v.fingerprints.release(caseId, keys);
    return true;
  } catch (err) {
    v.log?.(`[watson] releasing reserved hunt fingerprints failed: ${(err as Error).message}`);
    return false;
  }
}

/** Save #2: the outcome. `fn` maps the stored launching proposal to its next state. */
function saveOutcome(
  deps: WriterDeps,
  caseId: string,
  id: string,
  fn: (p: WatsonVeloLaunchProposal) => WatsonVeloLaunchProposal,
): Promise<WatsonChat> {
  return deps.chatStore.update(caseId, (c) => {
    const p = findLaunch(c, id);
    if (p.status !== "launching") throw new WatsonProposalStateError("apply", p.status);
    return replace(c, fn(p));
  });
}

async function runLaunch(
  v: VeloLaunchDeps,
  caseId: string,
  p: WatsonVeloLaunchProposal,
  actor: string,
  auditSuffix: string,
): Promise<VeloLaunchOutcome> {
  let req: VeloLaunchRequest;
  try {
    req = { mode: p.mode, vql: p.vql, title: p.title, ...(p.hostname ? { hostname: p.hostname } : {}) };
  } catch (err) {
    return { phase: "before-launch", error: (err as Error).message }; // the launch was never called
  }
  try {
    return await v.launch(caseId, req, actor, auditSuffix || undefined);
  } catch (err) {
    return { phase: "launch-unknown", error: (err as Error).message };
  }
}

const nothingRan = (o: VeloLaunchOutcome): boolean =>
  !o.launched && (o.phase === "invalid" || o.phase === "before-launch");

/** #3946: the launch's record, marked in the chat write that saves its outcome, so a stop cannot lose it. */
function launchRecord(p: WatsonVeloLaunchProposal, actor: string, ok: boolean, suffix = "") {
  return pendingRecordOf({
    action: "apply",
    actor,
    detail:
      (ok
        ? `Applied Watson's Velociraptor ${p.mode}: ${p.title}`
        : `Watson's Velociraptor ${p.mode} could not be confirmed (check Velociraptor): ${p.title}`
      ).slice(0, 200) + suffix,
    targetType: "hunt",
    targetId: p.targetId,
    ...(ok ? {} : { outcome: "error" as const }),
  });
}

/** A case closed or archived since the round: launch nothing, release this call's keys (G4). */
async function refuseIfFrozen(
  deps: WriterDeps,
  v: VeloLaunchDeps,
  caseId: string,
  p: WatsonVeloLaunchProposal,
  added: string[],
): Promise<void> {
  if (!(await v.isFrozen?.(caseId))) return;
  if (await releaseOrLog(v, caseId, added)) await backToPending(deps, v, caseId, p.id);
  throw new WatsonProposalConflict("the case is closed or archived. Watson launched nothing");
}

/** The audit words for a risky launch an analyst accepted; "" otherwise. */
function riskAcceptedNote(p: WatsonVeloLaunchProposal): string {
  const r = p.launching?.riskAccepted ?? p.launched?.riskAccepted;
  return r ? riskAcceptedText(r) : "";
}

/** Apply one velo_launch proposal: launch once, record the ids, or leave it uncertain. */
export async function applyVeloLaunch(
  deps: WriterDeps,
  caseId: string,
  proposalId: string,
  actor = "analyst",
  opts: { auditSuffix?: string; acceptRisk?: boolean; chained?: boolean } = {},
): Promise<{ chat: WatsonChat }> {
  const v = deps.veloLaunch;
  if (!v) throw new WatsonProposalConflict("Velociraptor launches are not set up on this server");
  const who = { by: actor, acceptRisk: opts.acceptRisk === true, chained: opts.chained === true };
  const { added, proposal: p } = await saveIntent(deps, v, caseId, proposalId, who); // marks it in flight
  const auditSuffix = (opts.auditSuffix ?? "") + riskAcceptedNote(p);
  try {
    await refuseIfFrozen(deps, v, caseId, p, added);
    const outcome = await runLaunch(v, caseId, p, actor, auditSuffix);
    return await settle(deps, v, caseId, p, outcome, { added, actor, auditSuffix });
  } finally {
    clearInFlight(caseId, proposalId);
  }
}

async function settle(
  deps: WriterDeps,
  v: VeloLaunchDeps,
  caseId: string,
  p: WatsonVeloLaunchProposal,
  outcome: VeloLaunchOutcome,
  by: { added: string[]; actor: string; auditSuffix: string },
): Promise<{ chat: WatsonChat }> {
  const { added, actor, auditSuffix } = by;
  const at = new Date().toISOString();
  if (outcome.launched) {
    const accepted = p.launching?.riskAccepted;
    const launched = { ...outcome.launched, at, by: actor, ...(accepted ? { riskAccepted: accepted } : {}) };
    const watch = initialWatch(p, launched, at); // saved WITH the ids: no applied collection goes unwatched
    const pendingRecord = launchRecord(p, actor, true, auditSuffix);
    const chat = await saveOutcome(deps, caseId, p.id, (s) => ({
      ...s,
      status: "applied",
      launched,
      ...(watch ? { watch } : {}),
      appliedAt: at,
      appliedBy: actor,
      pendingRecord,
    }));
    if (watch) v.onLaunched?.(caseId, p.id);
    return { chat: (await writePendingRecord(deps, caseId, { id: p.id, pendingRecord })) ?? chat };
  }
  const why = outcome.error ?? "the launch did not complete";
  if (nothingRan(outcome)) {
    const released = await releaseOrLog(v, caseId, added);
    if (released) {
      await saveOutcome(deps, caseId, p.id, (s) => ({ ...s, status: "pending", launching: undefined }));
      throw new WatsonProposalConflict(`Velociraptor refused the launch. Nothing ran: ${why}`);
    }
  }
  const pendingRecord = launchRecord(p, actor, false, auditSuffix);
  await saveOutcome(deps, caseId, p.id, (s) => ({
    ...s,
    status: "uncertain",
    launching: {
      ...(s.launching ?? { at, by: actor, fingerprint: s.fingerprint, reserved: added }),
      error: why,
    },
    pendingRecord,
  }));
  await writePendingRecord(deps, caseId, { id: p.id, pendingRecord });
  throw new WatsonLaunchUncertain(
    `Watson could not confirm the launch (${why}). Check Velociraptor. Then mark it as launched or try again.`,
  );
}
