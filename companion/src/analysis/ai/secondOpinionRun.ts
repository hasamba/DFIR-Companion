import { orWarn } from "../synthMeta.js";
import {
  buildSecondOpinion,
  buildReconcilePrompt,
  reconcileResponseSchema,
  mergeReconcileVerdicts,
  applyAcceptedSecondOpinion,
  setDeltaStatus,
  setAllPendingStatus,
  followRefereeStatus,
  type ReconcileResponse,
  type SecondOpinion,
  type SecondOpinionDelta,
} from "../secondOpinion.js";
import { stripAiSpans, withAiSpans } from "./aiSpan.js";
import { rethrowIfAiPreview } from "./aiPreviewScope.js";
import { neutralAuthored } from "./presidioAuthoredText.js";
import { anonRevision } from "../anonRevision.js";
import { dropToPrimaryCall, keepReopenedDecision, reopenedCall } from "../secondOpinionReopen.js";
import { carryAcceptedDecisions, freshDeltas } from "../secondOpinionTargets.js";
import {
  flagRefereeDismissals,
  guardCaseOf,
  refereeContextBlock,
  refereeHints,
} from "../secondOpinionGuard.js";
import { PresidioApprovalRequired } from "../presidio.js";
import { HostMergeDecisionRequired } from "../hostDuplicateGate.js";
import type { ForensicEvent, InvestigationState } from "../stateTypes.js";
import type { ScopeWindow } from "../scope.js";
import type { SynthThinkingInput } from "../synthThinking.js";
import { getReconcilePrompt } from "./prompts/index.js";
import type { AIProvider } from "../../providers/provider.js";
import type { RefereeModel } from "./providerRoster.js";
import { callAiJson, loadScopedEvents } from "./aiContext.js";
import { StateLock } from "../stateLock.js";
import { reconcileSimulationVerdict } from "../simulationVerdict.js";
import { loadHostAliasIndex } from "../hostScopeLoad.js";
import { synthesize, type SynthesisContext } from "./synthesis.js";

/**
 * The second-opinion QA cross-check (#418).
 *
 * Moved from AnalysisPipeline. A DIFFERENT model re-synthesizes the case independently and a
 * reconcile pass annotates every disagreement, so the analyst adjudicates model-vs-model instead of
 * taking one model's word for the case. Like ai/deepPassRun.ts it is a CONSUMER of synthesis — it
 * runs it twice, once normally and once as a non-destructive `dryRun` — which is why it lives
 * beside synthesis rather than inside it.
 *
 * Accepted deltas are durable: synthesize() re-applies them after its wholesale findings rewrite, so
 * a confirmed model-B finding survives every later re-synthesis.
 */

/** Both passes run through synthesis, plus the model B this feature exists for and its referee. */
export interface SecondOpinionContext extends SynthesisContext {
  readonly opts: SynthesisContext["opts"] & {
    secondOpinionProvider?: AIProvider;
    secondOpinionModelLabel?: string;
    referee?: RefereeModel;
  };
}

/**
 * Who judges the A-vs-B disagreements (#1466). Model B used to referee its own findings; now the
 * default is model A, and `opts.referee` (from DFIR_AI_RECONCILE_MODEL) overrides it with B or a
 * third model. Pure so the choice is testable without a run.
 */
export function pickReferee(opts: SecondOpinionContext["opts"], modelA: string): RefereeModel | undefined {
  if (opts.referee) return opts.referee;
  const provider = opts.synthesisProvider ?? opts.provider;
  return provider ? { provider, label: modelA } : undefined;
}

/** The configured synthesis model's label — what the primary provider is called, whoever answered. */
function configuredModelALabel(ctx: SecondOpinionContext): string {
  return ctx.opts.synthesisModelLabel ?? (ctx.opts.synthesisProvider ?? ctx.opts.provider)?.name ?? "model A";
}

// Every read-modify-write of the saved record runs under this per-case lock (#1587 review): a
// referee re-run holds the AI call OUTSIDE it, then re-reads, merges and saves inside it, so an
// accept/reject or a newer full run can never land between its re-read and its save.
const recordLock = new StateLock();
// One referee re-run per case at a time; a second press answers 409 instead of racing the first.
const refereeRerunsInFlight = new Set<string>();

/**
 * #3776: how a run is stopped when its case is closed or archived. `signal` aborts both syntheses
 * (pass 0 never persists after it); `stillOpen` throws to stop the run, and is called before model B
 * is paid for and again inside the record lock, right before the save.
 */
export interface SecondOpinionStop {
  signal?: AbortSignal;
  stillOpen?: () => Promise<void>;
}

export async function secondOpinion(
  ctx: SecondOpinionContext,
  caseId: string,
  opts: SynthThinkingInput & SecondOpinionStop = {},
): Promise<SecondOpinion> {
  const provider = ctx.opts.secondOpinionProvider;
  if (!provider) throw new Error("second-opinion model not configured (set DFIR_AI_SECOND_OPINION_MODEL)");
  if (!ctx.opts.secondOpinionStore) throw new Error("second-opinion store not configured");
  if ((await ctx.opts.stateStore.load(caseId)).forensicTimeline.length === 0) {
    throw new Error("nothing to review — import evidence and synthesize the case first");
  }
  // Deep-reasoning toggle (#121) flows into BOTH synthesis passes below, so model A's freshened
  // synthesis and model B's independent pass reason equally hard for the comparison.

  // Pass 0 — freshen the PRIMARY synthesis so model A reflects the CURRENT timeline. Without this,
  // a stale saved A vs a fresh model-B run produces deltas that are staleness artifacts (e.g. the
  // deterministic gap-silence / high-severity backfill findings) rather than real model
  // disagreements. Uses skip-if-unchanged (no `force`), so it's a NO-OP (no AI call) when A is
  // already current — it only re-synthesizes when the in-scope timeline/IOCs/scope changed.
  const a = await synthesize(ctx, caseId, {
    deepReasoning: opts.deepReasoning,
    thinkingTokens: opts.thinkingTokens,
    signal: opts.signal,
  });
  await opts.stillOpen?.(); // #3776: no model B or referee is paid for on a closed case
  // #2076: model A is the model that WROTE the synthesis being compared — the fallback when the
  // primary's safety filter stopped pass 0. Synth-meta records who answered (also when pass 0 was a
  // no-op); it is read before pass 1 so model B's run can never stand in for it.
  const modelA = (await ctx.opts.synthMetaStore?.load(caseId))?.synthModel || configuredModelALabel(ctx);

  // Pass 1 — independent synthesis with model B over the SAME current timeline/context, routed
  // through a different model and NOT persisted (dryRun). This is model B's analysis.
  const b = await synthesize(ctx, caseId, {
    dryRun: true,
    force: true,
    provider,
    deepReasoning: opts.deepReasoning,
    thinkingTokens: opts.thinkingTokens,
    signal: opts.signal,
  });

  const modelB = ctx.opts.secondOpinionModelLabel ?? provider.name;
  // The default referee runs on the configured primary, so it carries that label — never the fallback's.
  const referee = pickReferee(ctx.opts, configuredModelALabel(ctx));
  // `referee` stays "" until the verdict pass actually succeeds (reconcileDeltas stamps it), so a
  // failed or skipped pass never shows a referee that wrote nothing.
  // The scope window both syntheses read, and the scoped events the referee is shown: out-of-window
  // events, analyst-marked false positives and out-of-window findings stay out (#1466, #1757).
  const { scope, scoped } = await loadScopedEvents(ctx, caseId, a);
  let record = buildSecondOpinion({ a, b, modelA, modelB, scope, now: () => new Date().toISOString() });

  if (referee) record = await reconcileDeltas(ctx, caseId, referee, { a, b, record, scope, scoped });

  // #1590 — the new run ADDS to what the analyst already accepted; it no longer replaces it.
  const store = ctx.opts.secondOpinionStore;
  const saved = await recordLock.runExclusive(caseId, async () => {
    await opts.stillOpen?.(); // #3776: a case closed while the models ran keeps no record
    const merged = carryAcceptedDecisions(await store.load(caseId), record);
    await store.save(caseId, merged);
    return merged;
  });
  await recordAgreementRate(ctx, caseId, record, modelA, modelB);
  return saved;
}

/**
 * Pass 2 — annotate each disagreement with a rationale and a recommendation.
 *
 * BEST-EFFORT by design: if the reconcile call fails, the deterministic deltas are kept without
 * rationales rather than failing the whole second opinion. A comparison with no explanations is
 * still useful; no comparison at all is not. What the record must NOT do is hide the failure
 * (#1587): it keeps who was tried, why it failed, and the prompt, so the panel says so and the
 * analyst can re-run only this pass. A Presidio or merge gate is recorded the same way here — the
 * A/B work is not thrown away for it — and the referee-only re-run then raises the real gate.
 */
interface ReconcileInput {
  a: InvestigationState;
  b: InvestigationState;
  record: SecondOpinion;
  scope: ScopeWindow;
  // The cited events the referee sees are the scoped set synthesis read — never an out-of-window
  // event or an analyst-marked false positive (#1466 review).
  scoped: ForensicEvent[];
}

async function reconcileDeltas(
  ctx: SecondOpinionContext,
  caseId: string,
  referee: RefereeModel,
  input: ReconcileInput,
): Promise<SecondOpinion> {
  const { a, b, record, scope, scoped } = input;
  if (record.deltas.length === 0) return record;
  // #1596 — the referee sees the open threads and negative answers, and each A-only finding that may
  // be the last evidence for one; the verdicts then pass the same check in code.
  const guard = guardCaseOf(a, scoped);
  const guardText = { block: refereeContextBlock(guard, record.deltas), hints: refereeHints(guard, record) };
  await recordDeltaIds(ctx, caseId, record);
  // Marked as the models' own text for the Presidio gate; the markers never leave the process.
  const userPrompt = withAiSpans(() => buildReconcilePrompt(a, b, record.deltas, scoped, guardText, scope));
  const asked = askedReferee(referee);
  try {
    const parsed = await callReferee(ctx, caseId, a, asked, userPrompt, record);
    return flagRefereeDismissals(foldVerdicts(record, parsed, asked.current()), guard);
  } catch (err) {
    rethrowIfAiPreview(err); // a preview stops at its first request (#2491)
    return withRefereeFailure(ctx, caseId, record, asked.current(), userPrompt, err);
  }
}

/**
 * The referee prompt tags each disagreement with an id built from the models' titles
 * ("b_only:lateral-movement-velkor"). The Presidio gate matches values without regard to case, so
 * the slug is an occurrence of the model's own word; record the ids as AI-written text with the
 * answers they came from. Best effort: a failed write only means the gate holds that value.
 * An analyst decision that lands after the titles are read makes the snapshot stale (a Leave visible
 * forgets the titles that hold the value), so no id is recorded from it — as for a synthesis answer.
 */
async function recordDeltaIds(
  ctx: SecondOpinionContext,
  caseId: string,
  record: SecondOpinion,
): Promise<void> {
  const store = ctx.opts.aiAuthoredStore;
  if (!store) return;
  const readAt = anonRevision(caseId); // read BEFORE the titles are loaded
  const stillValid = () => anonRevision(caseId) === readAt;
  try {
    // Only ids built from a title the model wrote: a backfill finding's title comes from an event.
    // Compared token-neutral: a title holding a restored value never matches the masked record.
    // An id carries the visible values its title was recorded with, so it is forgotten with it.
    const written = new Map(
      (await store.loadEntries(caseId)).map((e) => [neutralAuthored(e.text), e.visible]),
    );
    for (const d of record.deltas) {
      const visible = written.get(neutralAuthored(d.title));
      if (visible) await store.record(caseId, [d.id], { visible, stillValid });
    }
  } catch (err) {
    ctx.log.warn(
      `[presidio] could not record the 2nd-opinion ids as AI-written text: ${(err as Error).message}`,
      {
        caseId,
      },
    );
  }
}

/**
 * The referee as it was actually asked (#2083). The default referee is the synthesis model, so a
 * safety stop moves it to DFIR_AI_SYNTH_FALLBACK_MODEL; the verdicts — or the failure — are then
 * credited to the fallback, the model that last answered. `pickReferee` keeps the configured
 * primary's label: that is who is ASKED first.
 */
interface AskedReferee {
  referee: RefereeModel;
  onFallback(label: string): void;
  current(): RefereeModel;
}

function askedReferee(referee: RefereeModel): AskedReferee {
  let answeredLabel = referee.label;
  return {
    referee,
    onFallback: (label) => {
      answeredLabel = label;
    },
    current: () => (answeredLabel === referee.label ? referee : { ...referee, label: answeredLabel }),
  };
}

const REFEREE_ERROR_MAX = 300;

/** One line, no control characters, capped — the message is persisted, logged and shown. */
function flattenRefereeError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  const flat = raw
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return (flat || "referee call failed").slice(0, REFEREE_ERROR_MAX);
}

/** Ask the referee. A parse that names none of the saved deltas is a failure, not an empty success. */
async function callReferee(
  ctx: SecondOpinionContext,
  caseId: string,
  loaded: InvestigationState,
  asked: AskedReferee,
  userPrompt: string,
  record: SecondOpinion,
): Promise<ReconcileResponse> {
  const parsed = await callAiJson(
    ctx,
    caseId,
    loaded,
    asked.referee.provider,
    "second-opinion-reconcile",
    getReconcilePrompt,
    userPrompt,
    (raw) => reconcileResponseSchema.parse(raw),
    // #2083: only the DEFAULT referee (the synthesis model) falls back on a safety stop. A referee
    // the analyst picked with DFIR_AI_RECONCILE_MODEL never does — even when it is the same model.
    ctx.opts.referee
      ? {}
      : { safetyFallback: { task: "second-opinion referee", onFallback: asked.onFallback } },
  );
  const ids = new Set(record.deltas.map((d) => d.id));
  if (!parsed.verdicts.some((v) => ids.has(v.id)))
    throw new Error("referee returned no verdict for any disagreement");
  return parsed;
}

/** Success: verdicts in, referee credited, any earlier failure and its saved prompt gone. */
function foldVerdicts(
  record: SecondOpinion,
  parsed: ReconcileResponse,
  referee: RefereeModel,
): SecondOpinion {
  const { refereeError: _e, refereePrompt: _p, ...rest } = mergeReconcileVerdicts(record, parsed);
  return { ...rest, referee: referee.label };
}

function withRefereeFailure(
  ctx: SecondOpinionContext,
  caseId: string,
  record: SecondOpinion,
  referee: RefereeModel,
  userPrompt: string,
  err: unknown,
): SecondOpinion {
  const message = flattenRefereeError(err);
  ctx.log.warn(`[second-opinion] reconcile pass failed: ${message}`, { caseId });
  const refereeError = { referee: referee.label, message, at: new Date().toISOString() };
  // Saved, shown to the analyst and re-sent by a referee-only re-run: never with the markers in it.
  return { ...record, refereeError, refereePrompt: stripAiSpans(userPrompt) };
}

/**
 * Re-run ONLY the referee over a saved second opinion whose referee failed (#1587), replaying the
 * exact prompt the failed attempt was given. No synthesis runs. The record is re-read after the AI
 * call and only referee-owned fields are written back, so an accept/reject made while the referee
 * was thinking survives, and a newer full run is never overwritten by an older one's verdicts.
 */
export async function rerunSecondOpinionReferee(
  ctx: SecondOpinionContext,
  caseId: string,
  stop: Pick<SecondOpinionStop, "stillOpen"> = {},
): Promise<{ record: SecondOpinion; failed: boolean }> {
  const store = ctx.opts.secondOpinionStore;
  if (!store) throw new Error("second-opinion store not configured");
  if (refereeRerunsInFlight.has(caseId)) throw new Error("a referee re-run is already running for this case");
  refereeRerunsInFlight.add(caseId);
  try {
    return await rerunReferee(ctx, caseId, store, stop);
  } finally {
    refereeRerunsInFlight.delete(caseId);
  }
}

async function rerunReferee(
  ctx: SecondOpinionContext,
  caseId: string,
  store: NonNullable<SecondOpinionContext["opts"]["secondOpinionStore"]>,
  stop: Pick<SecondOpinionStop, "stillOpen">,
): Promise<{ record: SecondOpinion; failed: boolean }> {
  const before = await store.load(caseId);
  if (!before) throw new Error("no second opinion to act on — run a second opinion first");
  const prompt = before.refereePrompt;
  if (!before.refereeError || !prompt)
    throw new Error("the referee did not fail on this second opinion — nothing to re-run");
  // Not before.modelA: that names who wrote A, which may be the fallback (#2076).
  const referee = pickReferee(ctx.opts, configuredModelALabel(ctx));
  if (!referee) throw new Error("no referee model configured");
  const state = await ctx.opts.stateStore.load(caseId);
  // The replayed prompt is the failed attempt's, byte for byte; one saved before #1596 has no guard
  // block. The deterministic flags below apply either way, against the case as it is now.
  const guard = guardCaseOf(state, (await loadScopedEvents(ctx, caseId, state)).scoped);
  let parsed: ReconcileResponse | undefined;
  let failure: unknown;
  const asked = askedReferee(referee);
  try {
    parsed = await callReferee(ctx, caseId, state, asked, prompt, before);
  } catch (err) {
    rethrowIfAiPreview(err); // a preview stops at its first request (#2491)
    // A gate is a question for the analyst, not a broken referee — the route shows the approval.
    if (err instanceof PresidioApprovalRequired || err instanceof HostMergeDecisionRequired) throw err;
    failure = err;
  }
  const record = await recordLock.runExclusive(caseId, async () => {
    await stop.stillOpen?.(); // #3776: a case closed while the referee ran keeps no verdicts
    const latest = await store.load(caseId);
    if (!latest || latest.generatedAt !== before.generatedAt)
      throw new Error(
        "this second opinion was replaced by a newer second opinion — its referee result was discarded",
      );
    const next = parsed
      ? flagRefereeDismissals(foldVerdicts(latest, parsed, asked.current()), guard)
      : withRefereeFailure(ctx, caseId, latest, asked.current(), prompt, failure);
    await store.save(caseId, next);
    return next;
  });
  if (parsed) await recordAgreementRate(ctx, caseId, record, record.modelA, record.modelB);
  return { record, failed: !parsed };
}

/**
 * Per-model quality telemetry (#74): stamp the agreement rate onto synth-meta so modelA vs modelB
 * can be compared empirically across runs, not just eyeballed on this one second-opinion panel.
 */
async function recordAgreementRate(
  ctx: SecondOpinionContext,
  caseId: string,
  record: SecondOpinion,
  modelA: string,
  modelB: string,
): Promise<void> {
  const deltaCount = freshDeltas(record).length; // carried decisions are not this run's (#1590)
  const denom = record.agreementCount + deltaCount;
  const card = ctx.opts.synthMetaStore;
  const perf = card?.recordSecondOpinionPerf(caseId, {
    modelA,
    modelB,
    referee: record.referee,
    agreementCount: record.agreementCount,
    deltaCount,
    agreementRate: denom > 0 ? record.agreementCount / denom : 0,
    at: record.generatedAt,
  });
  if (perf) await orWarn(card!, caseId, "the second-opinion figures", perf);
}

export async function applySecondOpinion(
  ctx: SecondOpinionContext,
  caseId: string,
  deltaId: string,
  accept: boolean,
): Promise<{ record: SecondOpinion; state: InvestigationState }> {
  return updateSecondOpinion(ctx, caseId, (current) => {
    if (!current.deltas.some((d) => d.id === deltaId))
      throw new Error(`unknown second-opinion delta: ${deltaId}`);
    return setDeltaStatus(current, deltaId, accept ? "accepted" : "rejected");
  });
}

export async function applyAllSecondOpinion(
  ctx: SecondOpinionContext,
  caseId: string,
  accept: boolean | "referee",
): Promise<{ record: SecondOpinion; state: InvestigationState }> {
  if (accept === false) return updateSecondOpinion(ctx, caseId, (c) => setAllPendingStatus(c, "rejected"));
  // #1596 — a bulk accept re-checks the held dismissals against the case as it is NOW: a twin that
  // supported an item when the referee ran may be gone, and a thread may have closed since.
  const state = await ctx.opts.stateStore.load(caseId);
  const guard = guardCaseOf(state, (await loadScopedEvents(ctx, caseId, state)).scoped);
  return updateSecondOpinion(ctx, caseId, (current) => {
    const checked = flagRefereeDismissals(current, guard);
    return accept === "referee" ? followRefereeStatus(checked) : setAllPendingStatus(checked, "accepted");
  });
}

/**
 * Keep or Drop one reopened decision (#1972). Keep: the decision stands and the primary model's new
 * call becomes the call it overrules. Drop: the decision is rejected and every finding it targeted
 * goes back to the primary's call, with the analyst's severity restores (#1973) re-applied on top.
 * Neither re-applies the accepted set: that writes accepted severities back ungraded, past the cap
 * synthesis gave them. Keep leaves the case as it is; Drop touches only its own findings.
 */
export async function resolveReopenedSecondOpinion(
  ctx: SecondOpinionContext,
  caseId: string,
  deltaId: string,
  keep: boolean,
): Promise<{ record: SecondOpinion; state: InvestigationState }> {
  const restores = keep ? [] : ((await ctx.opts.findingSeverityRestoreStore?.load(caseId)) ?? []);
  let dropped: SecondOpinionDelta | undefined;
  return updateSecondOpinion(
    ctx,
    caseId,
    async (current) => {
      const d = current.deltas.find((x) => x.id === deltaId);
      if (!d) throw new Error(`unknown second-opinion delta: ${deltaId}`);
      // #1990: read the findings inside the record lock, so a synthesis that saved since the route
      // looked is seen; a snapshot taken before the lock could Keep an already-replaced call.
      const findings = (await ctx.opts.stateStore.load(caseId)).findings;
      if (keep) return keepReopenedDecision(current, deltaId, findings);
      if (!reopenedCall(findings, d)) throw new Error(`second-opinion decision ${deltaId} is not reopened`);
      dropped = d;
      return setDeltaStatus(current, deltaId, "rejected");
    },
    (state) => (dropped ? dropToPrimaryCall(state, dropped, restores) : state),
  );
}

/** Load → decide → save under the record lock, then apply the accepted set to the case. */
async function updateSecondOpinion(
  ctx: SecondOpinionContext,
  caseId: string,
  decide: (current: SecondOpinion) => SecondOpinion | Promise<SecondOpinion>,
  // The change to the case. By default the accepted set is re-applied; a reopened Keep or Drop
  // (#1972) passes its own change instead, so it never writes an accepted severity back ungraded.
  onCase: (
    state: InvestigationState,
    record: SecondOpinion,
  ) => InvestigationState = applyAcceptedSecondOpinion,
): Promise<{ record: SecondOpinion; state: InvestigationState }> {
  const store = ctx.opts.secondOpinionStore;
  if (!store) throw new Error("second-opinion store not configured");
  const record = await recordLock.runExclusive(caseId, async () => {
    const current = await store.load(caseId);
    if (!current) throw new Error("no second opinion to act on — run a second opinion first");
    const next = await decide(current);
    await store.save(caseId, next);
    return next;
  });
  // #1595: an accepted delta can add, dismiss or re-rate a finding, so the simulation verdict is
  // re-applied over the result, with the analyst's override read fresh — under the state lock, so a
  // "treat as real intrusion" saved meanwhile is not overwritten by a stale answer.
  const aliasIndex = await loadHostAliasIndex(
    {
      ...(ctx.opts.assetOverridesStore ? { assetOverrides: ctx.opts.assetOverridesStore } : {}),
      ...(ctx.opts.velociraptorClientStore ? { fleet: ctx.opts.velociraptorClientStore } : {}),
    },
    caseId,
  );
  const write = async (): Promise<{ state: InvestigationState; changed: boolean }> => {
    const state = await ctx.opts.stateStore.load(caseId);
    const applied = reconcileSimulationVerdict(onCase(state, record), {
      treatAsReal: (await ctx.opts.synthMetaStore?.treatAsReal(caseId)) ?? false,
      aliasIndex,
    });
    if (applied !== state) await ctx.opts.stateStore.save(applied);
    return { state: applied, changed: applied !== state };
  };
  const { state, changed } = ctx.opts.stateLock
    ? await ctx.opts.stateLock.runExclusive(caseId, write)
    : await write();
  if (changed) ctx.opts.onState?.(state);
  return { record, state };
}
