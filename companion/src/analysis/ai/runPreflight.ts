import type { Logger } from "../../logging/logger.js";
import { untilAborted } from "../abortable.js";
import { toAnonPolicy, type AnonControlStore } from "../anonControl.js";
import type { AssetOverridesStore } from "../assetOverrides.js";
import type { HostAliasIndex } from "../hostAlias.js";
import { HostMergeDecisionRequired, pendingNearDuplicates } from "../hostDuplicateGate.js";
import type { HostDuplicateDismissalStore } from "../hostDuplicateDismissals.js";
import {
  loadDuplicateCheckHostNames,
  loadHostAliasIndex,
  loadPendingHostDuplicates,
} from "../hostScopeLoad.js";
import {
  PRESIDIO_SAMPLE_TEXT,
  PresidioScanError,
  PresidioTimeoutError,
  type PresidioLayer,
} from "../presidio.js";
import type { InvestigationState } from "../stateTypes.js";
import type { StateStore } from "../stateStore.js";
import type { SuperTimelineStore } from "../superTimelineStore.js";
import type { CaseFleetInventory } from "../velociraptorClientStore.js";
import { activeAiPreview } from "./aiPreviewScope.js";
import { presidioEnabledFor, presidioScanFailed } from "./presidioScan.js";
import { throwIfSuperseded } from "./synthesisCall.js";

/**
 * What a run checks before it spends anything (#4168, #4189): is the Presidio analyzer up, and does a
 * duplicate-host decision hold the case. `runPreflight` asks both.
 *
 * The Presidio gate scans the finished prompt, so a dead analyzer used to be found only after the
 * backup, the whole-case load and the prompt build — minutes on a large case, for a run that could
 * never finish. `presidioPreflight` asks the analyzer the Settings health question first. It never
 * replaces the gate: an analyzer that fails later is still stopped there, and the gate still fails
 * closed.
 *
 * `hostHoldPreflight` does the same for the merge gate (`resolveHostsOrThrow`), which a run reached
 * only after its backup and case load, and a deep pass only after every paid batch. The gate stays: a
 * pair that arrives while the run works is still caught there.
 */

/** A second try covers an analyzer that is restarting; longer would only delay the answer. */
export const PRESIDIO_PREFLIGHT_RETRY_MS = 3_000;
/** The hold count is a courtesy on a run that has already stopped, so it may not delay the answer. */
export const PREFLIGHT_HOLD_READ_MS = 5_000;

/** The stores the duplicate-host gate reads. */
interface HostGateContext {
  readonly opts: {
    assetOverridesStore?: AssetOverridesStore;
    velociraptorClientStore?: CaseFleetInventory;
    hostDuplicateDismissalStore?: HostDuplicateDismissalStore;
    superTimelineStore?: SuperTimelineStore;
  };
}

export interface RunPreflightContext extends HostGateContext {
  readonly log: Logger;
  readonly opts: HostGateContext["opts"] & {
    stateStore: StateStore;
    anonStore?: AnonControlStore;
    presidio?: PresidioLayer;
  };
}

/** Resolves after `ms`, or rejects as soon as the job is cancelled. Leaves no timer behind. */
async function pause(ms: number, signal: AbortSignal | undefined): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await untilAborted(new Promise<void>((resolve) => (timer = setTimeout(resolve, ms))), signal);
  } finally {
    clearTimeout(timer);
  }
}

/** Why the analyzer is down, or undefined when it answered or was merely slow. */
async function analyzerFault(presidio: PresidioLayer, signal: AbortSignal | undefined): Promise<unknown> {
  if (!presidio.healthClient) return undefined;
  throwIfSuperseded(signal);
  // The fixed synthetic sample, never case text.
  const answer = presidio.healthClient.analyze(PRESIDIO_SAMPLE_TEXT);
  // A cancelled run stops waiting for this request; its later failure is nobody's error.
  answer.catch(() => undefined);
  try {
    await untilAborted(answer, signal);
    return undefined;
  } catch (err) {
    throwIfSuperseded(signal);
    // No answer in time is not "down": a single-worker analyzer queues behind another case's scan.
    // The real scan, with its own longer budget, decides that one.
    return err instanceof PresidioTimeoutError ? undefined : err;
  }
}

/**
 * Stop a run that needs Presidio while the analyzer is down, before the run costs anything. Refused or
 * unusable answers only, twice, a few seconds apart; then the gate's own PresidioScanError, so the
 * analyst gets the same message and the same two ways on. A no-op whenever the gate would not scan:
 * not configured, masking or Presidio off for the case, or an AI preview (which reports it itself).
 */
export async function presidioPreflight(
  ctx: RunPreflightContext,
  caseId: string,
  signal?: AbortSignal,
): Promise<void> {
  const { presidio, anonStore } = ctx.opts;
  if (!presidio?.healthClient || activeAiPreview()) return;
  const control = anonStore ? await anonStore.load(caseId) : null;
  if (!toAnonPolicy(control).enabled || !presidioEnabledFor(control)) return;

  if ((await analyzerFault(presidio, signal)) === undefined) return;
  ctx.log.warn(`[presidio] the analyzer at ${presidio.url} did not answer — checking once more`, { caseId });
  await pause(presidio.healthRetryMs ?? PRESIDIO_PREFLIGHT_RETRY_MS, signal).catch((err: unknown) => {
    throwIfSuperseded(signal);
    throw err;
  });
  const fault = await analyzerFault(presidio, signal);
  if (fault === undefined) return;

  const stop = presidioScanFailed(presidio.url, fault);
  const held = await heldPairCount(ctx, caseId, signal);
  throwIfSuperseded(signal);
  throw held === 0 ? stop : new PresidioScanError(`${stop.message} ${alsoOnHold(held)}`, stop.timedOut);
}

/** The count only: host names are the case's own text and stay out of the message. */
const alsoOnHold = (held: number): string =>
  `Also on hold: ${held} possible duplicate host${held === 1 ? "" : "s"} awaiting a merge decision. ` +
  "Decide each pair in the Duplicate Hosts panel.";

/**
 * How many name pairs would hold this case next, so the analyst hears about both stops at once. The
 * cheap read the panel uses. Best effort: 0 when it fails, is slow, or the gate is not wired.
 */
async function heldPairCount(
  ctx: RunPreflightContext,
  caseId: string,
  signal: AbortSignal | undefined,
): Promise<number> {
  const dismissals = ctx.opts.hostDuplicateDismissalStore;
  if (!dismissals) return 0;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const tooSlow = new Promise<number>((resolve) => {
    timer = setTimeout(() => resolve(0), PREFLIGHT_HOLD_READ_MS);
  });
  const read = pendingHostPairs(ctx, dismissals, caseId, signal).then(
    (pairs) => pairs.length,
    (err: unknown) => {
      ctx.log.debug(`[presidio] duplicate-host count not read: ${(err as Error).message}`, { caseId });
      return 0;
    },
  );
  try {
    return await Promise.race([read, tooSlow]);
  } finally {
    clearTimeout(timer);
  }
}

/** The pairs awaiting a decision, from the host names alone: the case itself is not loaded. */
const pendingHostPairs = (
  ctx: RunPreflightContext,
  dismissals: HostDuplicateDismissalStore,
  caseId: string,
  signal: AbortSignal | undefined,
) =>
  loadPendingHostDuplicates(
    { ...hostNameSources(ctx), state: ctx.opts.stateStore, dismissals },
    caseId,
    signal ? { signal } : {},
  );

/**
 * Stop a run that the merge gate would hold, before the run costs anything (#4189). Throws the gate's
 * own HostMergeDecisionRequired, so every caller reports the hold as it does today. A no-op when the
 * gate is not wired, and inside an AI preview, which may not open the super-timeline's storage.
 *
 * Not part of `presidioPreflight`: a second look with nothing to promote finishes on a held case.
 */
export async function hostHoldPreflight(
  ctx: RunPreflightContext,
  caseId: string,
  signal?: AbortSignal,
): Promise<void> {
  const dismissals = ctx.opts.hostDuplicateDismissalStore;
  if (!dismissals || activeAiPreview()) return;
  throwIfSuperseded(signal);
  const pending = await untilAborted(pendingHostPairs(ctx, dismissals, caseId, signal), signal);
  if (!pending.length) return;
  // With no forensic row synthesize() answers "nothing to synthesize" before its gate. Two spellings
  // seen only in the super-timeline must not turn that answer into a hold.
  const page = await untilAborted(ctx.opts.stateStore.queryForensicTimeline(caseId, { limit: 1 }), signal);
  if (page.entities.length) throw new HostMergeDecisionRequired(pending);
}

/** Both checks. Presidio first: its message already carries the number of pairs. */
export async function runPreflight(
  ctx: RunPreflightContext,
  caseId: string,
  signal?: AbortSignal,
): Promise<void> {
  await presidioPreflight(ctx, caseId, signal);
  await hostHoldPreflight(ctx, caseId, signal);
}

const hostNameSources = (ctx: HostGateContext) => ({
  ...(ctx.opts.assetOverridesStore ? { assetOverrides: ctx.opts.assetOverridesStore } : {}),
  ...(ctx.opts.velociraptorClientStore ? { fleet: ctx.opts.velociraptorClientStore } : {}),
  ...(ctx.opts.superTimelineStore ? { superTimeline: ctx.opts.superTimelineStore } : {}),
});

// The pre-synthesis merge gate. Runs before the prompt is built: a blocked run spends no tokens, writes no state.
//
// RETURNS the index it had to build anyway, because every downstream render site needs the same one
// and rebuilding it per site would re-read both stores a dozen times per run. The GATE is enabled
// only when the dismissal store is wired (see PipelineOptions), but the INDEX is always built — a
// merge must still resolve host names even on an install running with the gate off.
export async function resolveHostsOrThrow(
  ctx: HostGateContext,
  caseId: string,
  state: InvestigationState,
): Promise<HostAliasIndex> {
  const sources = hostNameSources(ctx);
  const aliasIndex = await loadHostAliasIndex(sources, caseId);
  const dismissalStore = ctx.opts.hostDuplicateDismissalStore;
  if (!dismissalStore) return aliasIndex;
  // The same host list the Scope & Clearance banner and the merge panel read (hostScopeLoad.ts).
  const hostNames = await loadDuplicateCheckHostNames(
    { ...sources, state: { load: async () => state } },
    caseId,
    aliasIndex,
  );
  const pending = pendingNearDuplicates(hostNames, aliasIndex, await dismissalStore.load(caseId));
  if (pending.length) throw new HostMergeDecisionRequired(pending);
  return aliasIndex;
}
