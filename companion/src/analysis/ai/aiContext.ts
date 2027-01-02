import type { AIProvider } from "../../providers/provider.js";
import type { ConverseRestoredSend, ConverseSession, GatedConverseRequest } from "./converseRestored.js";
import type { Logger } from "../../logging/logger.js";
import type { AssetOverridesStore } from "../assetOverrides.js";
import type { FalsePositiveMarker, FalsePositiveStore } from "../falsePositive.js";
import { applyFalsePositive, filterFalsePositiveEvents } from "../falsePositive.js";
import { projectScope } from "../scopeProject.js";
import type { HostAliasIndex } from "../hostAlias.js";
import { loadHostAliasIndex } from "../hostScopeLoad.js";
import { filterEventsByScope, NO_SCOPE, type ScopeStore, type ScopeWindow } from "../scope.js";
import { selectSynthesisEvents } from "../synthSelect.js";
import { maxPromptEvents } from "../synthGroup.js";
import { estimateTokens, remainingBudget, fitItemsToBudget } from "../promptBudget.js";
import type { StateStore } from "../stateStore.js";
import type { ForensicEvent, InvestigationState } from "../stateTypes.js";
import type { CaseFleetInventory } from "../velociraptorClientStore.js";
import type { KevCatalog } from "../kev.js";
import type { PresidioCoverage } from "./providerCall.js";
import type { GatedAnalyzeRequest, PromptEntities } from "./maskRequest.js";
import { SynthesisModelChoice, type SynthesisFallback } from "./synthesisFallback.js";
import { toReadableAiError } from "./aiReplyUnreadable.js";
import { fenceEvidence, withEvidenceRule } from "./evidenceRule.js";

/**
 * What an AI-backed pipeline method needs from AnalysisPipeline, and nothing else (#418).
 *
 * This is the seam #384 established for the importers, widened to the shape the AI calls actually
 * need. It is a WIDER interface than `ImportContext` because these methods genuinely reach further:
 * an importer parses a file, but a report has to pick a provider, honour the anonymisation policy,
 * count the tokens against a budget and retry a flaky model. The interface is still narrow where it
 * counts — nothing here can synthesize, write state, or reach a store the method does not name.
 *
 * WHY THE PROVIDER CALL IS ONE METHOD. `analyzeRestored` is not a thin wrapper around
 * `provider.analyze`. It is the gate: per-case anonymisation of the prompt, OCR redaction of the
 * images, the Presidio approval check, cost accounting, usage logging, and restoring the real values
 * into the parsed response before any schema sees it. Every extracted family calls the model through
 * this one member precisely so none of them can accidentally skip a step of that chain.
 */
export interface AiCallContext {
  /**
   * The pipeline options an AI-backed report may read. Enumerated rather than widened to
   * PipelineOptions for the reason ImportContext gives: the type states the real dependency, and a
   * report that has no business touching the hypothesis store or the synthesis knobs cannot reach
   * them because they are not on this type.
   */
  readonly opts: {
    synthesisProvider?: AIProvider;
    /** The main provider: the synthesis model when no synthesisProvider is set. */
    provider?: AIProvider;
    /** The safety-stop fallback and its retry budget (#1734/#1740), for calls that opt in (#2083). */
    synthesisFallback?: SynthesisFallback;
    synthesisSafetyRetries?: number;
    synthesisModelLabel?: string;
    stateStore: StateStore;
    falsePositiveStore?: FalsePositiveStore;
    scopeStore?: ScopeStore;
    retries?: number;
    backoffMs?: number;
  };

  /** The server log. Optional: test contexts omit it. */
  readonly log?: Logger;

  /** The vision provider, or a thrown error naming what the analyst was trying to do. */
  requireProvider(purpose: string): AIProvider;

  /** The CISA KEV catalog for `buildSynthesisContext`; undefined when no store is wired. */
  getKevCatalog(): Promise<KevCatalog | undefined>;

  /** The module-level retry, plus the per-attempt WARN and the ai_retry operational metric. */
  withRetry<T>(
    caseId: string,
    label: string,
    fn: () => Promise<T>,
    retries: number,
    backoffMs: number,
  ): Promise<T>;

  /**
   * Count one retry the caller ran itself (#1740: a safety-stopped synthesis asked again) in the
   * same ai_retry metric the module-level retry records. Optional: test contexts omit it.
   */
  recordRetry?(caseId: string, label: string, err: unknown): void;

  /** The anonymise → OCR-redact → Presidio-gate → call → restore chain. See the note above. */
  analyzeRestored(
    caseId: string,
    state: InvestigationState,
    provider: AIProvider,
    req: GatedAnalyzeRequest,
    label?: string,
    skipPresidioGate?: PresidioCoverage,
  ): Promise<unknown>;

  /** The same gate for one send of a tool-calling conversation (Watson phase 5): converseRestored.ts. */
  converseRestored?(
    caseId: string,
    state: InvestigationState,
    provider: AIProvider,
    req: GatedConverseRequest,
    session: ConverseSession,
    label?: string,
  ): Promise<ConverseRestoredSend>;
}

/** `opts.retries` / `opts.backoffMs` with the defaults every AI call site repeated inline. */
export function retryPolicy(ctx: AiCallContext): { retries: number; backoffMs: number } {
  return { retries: ctx.opts.retries ?? 3, backoffMs: ctx.opts.backoffMs ?? 500 };
}

/**
 * The tail EVERY read-only AI call in this directory shares (#453): retry the restore-wrapped
 * provider call, then hand the raw JSON to the caller's own schema parse and sanitizer.
 *
 * It lives here rather than being re-derived per family because getting it wrong is silent. The
 * `kind` string must be the SAME value in both places it appears — `withRetry` uses it for the
 * per-attempt log line and `analyzeRestored` for anonymisation telemetry — and a mismatch produces
 * a working call whose telemetry quietly attributes itself to the wrong feature. One parameter now
 * feeds both.
 *
 * Parsing stays the caller's business: every call site has its own zod schema, and most have a
 * sanitizer that needs case state (valid event ids, known hypothesis ids) to reject what the model
 * invented. Those checks are the actual safety property and they do not generalise.
 *
 * Callers that MUTATE state (extraction's batch loop, synthesis) deliberately do not use this —
 * they hold the state lock across the call and need the surrounding structure.
 */
export async function callAiJson<T>(
  ctx: AiCallContext,
  caseId: string,
  loaded: InvestigationState,
  provider: AIProvider,
  kind: string,
  systemPrompt: string | (() => string),
  userPrompt: string,
  parse: (raw: unknown) => T,
  options: AiCallOptions = {},
): Promise<T> {
  const { retries, backoffMs } = retryPolicy(ctx);
  const ask = (p: AIProvider) =>
    ctx.analyzeRestored(
      caseId,
      loaded,
      p,
      // Resolved per ATTEMPT when a resolver is passed. DFIR_AI_*_PROMPT_FILE is documented as
      // "re-read on each AI call", so an operator fixing a broken prompt file mid-retry must see
      // it take effect on the next attempt. Callers whose original resolved once pass a string.
      {
        systemPrompt: typeof systemPrompt === "function" ? systemPrompt() : systemPrompt,
        userPrompt,
        images: [],
        ...(options.signal ? { signal: options.signal } : {}),
        ...(options.promptEntities ? { promptEntities: options.promptEntities } : {}),
        ...(options.cachePrefix ? { cachePrefix: options.cachePrefix } : {}),
        ...(options.beforeSend ? { beforeSend: options.beforeSend } : {}),
        ...(options.maskRows ? { maskRows: options.maskRows } : {}),
        ...(options.maskKeyLines ? { maskKeyLines: options.maskKeyLines } : {}),
      },
      kind,
    );
  const choice = safetyChoice(ctx, provider, options.safetyFallback);
  const answer = choice
    ? () => askWithFallback(ctx, caseId, kind, choice, ask, options)
    : () => ask(provider);
  // The schema wrap sits OUTSIDE the retry loop (#2459): a bad shape is still retried as before,
  // and only the final failure is turned into a plain sentence for the analyst.
  try {
    return await ctx.withRetry(caseId, kind, async () => parse(await answer()), retries, backoffMs);
  } catch (err) {
    throw toReadableAiError(err, ctx.log, caseId, kind);
  }
}

/** The opt-in safety-stop fallback for one callAiJson call (#2083). */
export interface AiCallSafetyFallback {
  /** Names the work in the log and in the exhaustion error ("explain event"). */
  task: string;
  /** Called with the fallback's label when the fallback answered instead of the primary. */
  onFallback?: (label: string) => void;
}

export interface AiCallOptions {
  /**
   * Opt in to the synthesis safety-stop rule (#2083): retry on the primary per
   * DFIR_AI_SYNTH_SAFETY_RETRIES, then answer on DFIR_AI_SYNTH_FALLBACK_MODEL. Applies ONLY when
   * `provider` is the synthesis model — a model the analyst picked for this work (the reconcile
   * override, the Velociraptor model, model B) is a different provider object and never falls back.
   */
  safetyFallback?: AiCallSafetyFallback;
  /** Checked before a safety retry or the switch, so a cancelled call starts no further call. */
  signal?: AbortSignal;
  /** Entities in this prompt the case state does not know yet; masked for this call only. */
  promptEntities?: PromptEntities;
  /** The clear leading part of userPrompt that may be cached (#2658); the gate masks it or drops it. */
  cachePrefix?: string;
  /** Run after masking and Presidio, immediately before the send; a throw stops the send. */
  beforeSend?: () => Promise<void>;
  /** Raw rows the prompt holds: the gate reads them for key lines to hide (#4277), and sends none. */
  maskRows?: readonly ForensicEvent[];
  /** Key lines of the texts the prompt was cut from: the gate hides them (#4284). */
  maskKeyLines?: readonly string[];
}

/** One SynthesisModelChoice per call, or undefined when the call keeps today's behaviour. */
function safetyChoice(
  ctx: AiCallContext,
  provider: AIProvider,
  fallback: AiCallSafetyFallback | undefined,
): SynthesisModelChoice | undefined {
  if (!fallback || provider !== (ctx.opts.synthesisProvider ?? ctx.opts.provider)) return undefined;
  return new SynthesisModelChoice(
    provider,
    ctx.opts.synthesisModelLabel ?? `${provider.name}/${provider.model}`,
    ctx.opts.synthesisFallback,
    ctx.opts.synthesisSafetyRetries,
    fallback.task,
  );
}

async function askWithFallback(
  ctx: AiCallContext,
  caseId: string,
  kind: string,
  choice: SynthesisModelChoice,
  ask: (p: AIProvider) => Promise<unknown>,
  options: AiCallOptions,
): Promise<unknown> {
  const task = options.safetyFallback?.task ?? kind;
  const wasOnFallback = choice.fallbackFrom !== undefined;
  const raw = await choice.ask(
    ask,
    () => {
      if (options.signal?.aborted) throw new Error(`${task} cancelled`);
    },
    (from, to) =>
      ctx.log?.warn(
        `[${kind}] ${from}'s safety filter stopped the ${task} — answering on the fallback model ${to}`,
        {
          caseId,
        },
      ),
    (err, stops) => {
      ctx.log?.warn(
        `[${kind}] ${choice.primaryName}'s safety filter stopped the ${task} (${stops}) — asking it once more`,
        { caseId },
      );
      ctx.recordRetry?.(caseId, kind, err);
    },
  );
  // Reported once, on the answer that switched — a parse retry already on the fallback is not news.
  if (!wasOnFallback && choice.fallbackFrom !== undefined)
    options.safetyFallback?.onFallback?.(choice.answeredByLabel);
  return raw;
}

/**
 * The two-stage event filter every case-wide AI call runs before building its prompt.
 *
 * Kept as one function because the two stages are not interchangeable and the order matters:
 * `inWindow` is after the analyst's investigation scope (out-of-window activity is not part of this
 * case), and `scoped` additionally drops what the analyst confirmed legitimate (so the model never
 * reasons from benign activity). Synthesis needs both counts separately to attribute its coverage
 * audit; every other caller wants only `scoped`.
 *
 * Nothing here mutates state — callers filter a COPY, so un-marking a false positive restores the
 * event everywhere.
 */
export async function loadScopedEvents(
  ctx: AiCallContext,
  caseId: string,
  state: InvestigationState,
): Promise<{
  markers: FalsePositiveMarker[];
  scope: ScopeWindow;
  inWindow: ForensicEvent[];
  scoped: ForensicEvent[];
  /** The case as the report shows it: scope and false-positive marks on findings and IOCs too. */
  reported: InvestigationState;
}> {
  const markers = ctx.opts.falsePositiveStore ? await ctx.opts.falsePositiveStore.load(caseId) : [];
  const scope = ctx.opts.scopeStore ? await ctx.opts.scopeStore.load(caseId) : NO_SCOPE;
  const inWindow = filterEventsByScope(state.forensicTimeline, scope);
  const scoped = filterFalsePositiveEvents(inWindow, markers);
  return {
    markers,
    scope,
    inWindow,
    scoped,
    // Built only when read: most callers want the events, and some hold only those.
    get reported() {
      const projected = { ...projectScope(state, scope), forensicTimeline: scoped };
      return applyFalsePositive(projected, markers);
    },
  };
}

/**
 * The host-identity index every AI prompt in this directory renders through — case reports,
 * analyst Q&A / event explanation, and hunt suggestions alike. `loadHostAliasIndex`
 * (hostScopeLoad.ts) is the ONE builder the whole host-merge feature shares; every family calling
 * it here, instead of growing its own copy, is what keeps a report, an answer and a hunt agreeing
 * with synthesis on which spellings are one machine.
 *
 * Deliberately NOT synthesis's `resolveHostsOrThrow` (runPreflight.ts): that ALSO throws
 * `HostMergeDecisionRequired` for an unresolved near-duplicate, which is right for synthesis (it can
 * wait for the analyst's decision) but wrong for every caller in this directory — a report is a
 * user-requested export, a question deserves an answer, and a hunt suggestion must not go dark,
 * merge decision pending or not. So this only ever BUILDS the index: it never reads
 * hostDuplicateDismissalStore and can never gate. Do not widen it to take one — that would put the
 * gate back in reach of a call site that must never throw it.
 *
 * Takes a minimal structural type — the two stores, not one of the *Context interfaces — so
 * CaseReportContext, AnalystQueryContext and HuntContext's `opts` all satisfy it without a cast.
 */
export async function loadCtxAliasIndex(
  opts: { assetOverridesStore?: AssetOverridesStore; velociraptorClientStore?: CaseFleetInventory },
  caseId: string,
): Promise<HostAliasIndex> {
  return loadHostAliasIndex(
    { assetOverrides: opts.assetOverridesStore, fleet: opts.velociraptorClientStore },
    caseId,
  );
}

/**
 * Render the timeline into the prompt, trimmed so the WHOLE request fits the model's context.
 *
 * The dance is subtle enough to be worth having in one place: cap to the synthesis event budget,
 * measure what the rendered rows cost against the budget left over after the fixed overhead, and —
 * when they do not fit — RE-SELECT for the smaller count rather than truncating the list. Re-running
 * the selector is what keeps the kept events the most significant ones; slicing would keep whichever
 * happened to sort first.
 */
export function fitTimelineText(
  scopedEvents: ForensicEvent[],
  renderEvent: (e: ForensicEvent) => string,
  overheadTokens: number,
): string {
  // #3238: the rows are case data — fenced so a row cannot pose as an instruction or close the block.
  return fenceEvidence(
    "timeline",
    fitTimelineEvents(scopedEvents, renderEvent, overheadTokens).map(renderEvent).join("\n") ||
      "(no events yet)",
  );
}

/**
 * The events fitTimelineText renders, for a caller that must tell the analyst how many of the
 * in-scope events the model actually saw (#1411): the trim is otherwise silent.
 */
export function fitTimelineEvents(
  scopedEvents: ForensicEvent[],
  renderEvent: (e: ForensicEvent) => string,
  overheadTokens: number,
): ForensicEvent[] {
  const events = selectSynthesisEvents(scopedEvents, maxPromptEvents());
  const fit = fitItemsToBudget(events, renderEvent, remainingBudget(overheadTokens));
  return fit < events.length ? selectSynthesisEvents(scopedEvents, fit) : events;
}

/** The fixed overhead of a report prompt: the system prompt plus its non-timeline blocks. */
export function promptOverhead(systemPrompt: string, ...blocks: string[]): number {
  return estimateTokens(withEvidenceRule(systemPrompt)) + estimateTokens(blocks.join("")) + 300;
}
