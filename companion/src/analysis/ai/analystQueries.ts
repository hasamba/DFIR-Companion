import type { AssetOverridesStore } from "../assetOverrides.js";
import { explainEventSchema, fpSimilaritySchema, type ExplainEventResult } from "../responseSchema.js";
import type { ForensicEvent, InvestigationState } from "../stateTypes.js";
import type { SuperTimelineStore } from "../superTimelineStore.js";
import { buildSynthesisContext } from "../synthSelect.js";
import type { CaseFleetInventory } from "../velociraptorClientStore.js";
import { getExplainEventPrompt, getFpSimilarityPrompt } from "./prompts/index.js";
import type { PromotionIntent } from "../ingest/timelineImports.js";
import { callAiJson, loadCtxAliasIndex, loadScopedEvents, type AiCallContext } from "./aiContext.js";
import { promptRowText } from "../outcomeTag.js";
import { renderFoldSuffix } from "../synthGroup.js";
import { renderActionTags } from "../webRequestTag.js";
import { plainPromptDescription, PROMPT_DESCRIPTION_WIDE_MAX } from "./promptDescription.js";
import type { AiControlStore } from "../aiControl.js";
import type { HuntOutcomeStore } from "../huntOutcomeStore.js";
import type { HypothesisStore } from "../hypothesisStore.js";
import type { NotebookStore } from "../notebookStore.js";
import type { AnalystDecisionStores } from "./analystContext.js";
import { fenceEvidence } from "./evidenceRule.js";

/**
 * The "answer this specific question" AI calls (#418).
 *
 * Moved from AnalysisPipeline (see ai/caseReports.ts for the pattern). Unlike the case reports,
 * which write a document about the whole case, each of these is pointed at something the analyst
 * just clicked: an event they want explained, an item they just rejected. Both are single-shot, and
 * only explainEvent can change the case — by promoting the one raw event it was asked about. A
 * free-form question about the case is Watson's job (ai/watson/), which retired "Ask the LLM".
 */

/**
 * What explainEvent needs on top of the shared AI-call seam, to reach the raw record — plus the two
 * stores explainEvent() resolves canonical host identity from (see `loadCtxAliasIndex` in
 * aiContext.ts), so an event explanation reads a merged near-duplicate as one machine.
 */
export interface AnalystQueryContext extends AiCallContext {
  readonly opts: AiCallContext["opts"] &
    AnalystDecisionStores & {
      superTimelineStore?: SuperTimelineStore;
      assetOverridesStore?: AssetOverridesStore;
      velociraptorClientStore?: CaseFleetInventory;
      hypothesisStore?: HypothesisStore;
      huntOutcomeStore?: HuntOutcomeStore;
      notebookStore?: NotebookStore;
      aiControlStore?: AiControlStore;
    };
  promoteSuperTimeline(
    caseId: string,
    events: ForensicEvent[],
    opts: { importedAt: string; intent: PromotionIntent; tagById?: Record<string, string[]>; note?: string },
  ): Promise<InvestigationState>;
}

/**
 * Resolve the event to explain, promoting it out of the raw record first if that is where it lives.
 *
 * TARGETED lookup, not a paged scan (#406): the previous `query(caseId, {})` returned only the first
 * DEFAULT_SUPER_QUERY_LIMIT (500) rows and searched those, so explaining an event past row 500 threw
 * "event not found" for an event that plainly existed.
 *
 * Promotion happens BEFORE the model sees anything, so the universe stays the forensic timeline —
 * the invariant that the model reads only the forensic record holds literally here.
 */
async function resolveFocalEvent(
  ctx: AnalystQueryContext,
  caseId: string,
  loaded: InvestigationState,
  eventId: string,
): Promise<{ loaded: InvestigationState; event: ForensicEvent }> {
  let state = loaded;
  let event = state.forensicTimeline.find((e) => e.id === eventId);
  if (!event && ctx.opts.superTimelineStore) {
    const raw = await ctx.opts.superTimelineStore.get(caseId, eventId);
    if (raw) {
      state = await ctx.promoteSuperTimeline(caseId, [raw], {
        importedAt: new Date().toISOString(),
        intent: "explain",
        note: `Promoted 1 raw event for "explain this event"`,
      });
      event = state.forensicTimeline.find((e) => e.id === eventId);
    }
  }
  if (!event) throw new Error(`event not found: ${eventId}`);
  return { loaded: state, event };
}

/** Events adjacent in time plus events on the same asset, capped at 15 total. */
function selectContextEvents(universe: ForensicEvent[], focal: ForensicEvent): ForensicEvent[] {
  const sorted = [...universe].sort((a, b) => (a.timestamp || "").localeCompare(b.timestamp || ""));
  const focalIdx = sorted.findIndex((e) => e.id === focal.id);
  const nearby = [
    ...sorted.slice(Math.max(0, focalIdx - 7), focalIdx),
    ...sorted.slice(focalIdx + 1, focalIdx + 8),
  ];
  const sameAsset = focal.asset
    ? universe.filter((e) => e.id !== focal.id && e.asset === focal.asset).slice(0, 10)
    : [];
  const contextIds = new Set([...nearby.map((e) => e.id), ...sameAsset.map((e) => e.id)]);
  return [...contextIds]
    .map((id) => universe.find((e) => e.id === id)!)
    .filter(Boolean)
    .slice(0, 15);
}

// Explain a single forensic event in context (issue #141). Single text-only AI call.
//
// NO LONGER EPHEMERAL, and that is the point. Asking about a raw super-timeline event PROMOTES it
// into the forensic timeline first, so the model still only ever reads the forensic record — the
// invariant forensicGate.ts states. Promotion is the same seam runSecondLook uses, and it is
// honest: clicking "explain this" is the analyst declaring the event interesting, which is
// precisely what the forensic timeline means. One event, recorded with a note saying why.
export async function explainEvent(
  ctx: AnalystQueryContext,
  caseId: string,
  eventId: string,
): Promise<ExplainEventResult> {
  const provider = ctx.opts.synthesisProvider ?? ctx.requireProvider("event explanation");
  let loaded = await ctx.opts.stateStore.load(caseId);

  const resolved = await resolveFocalEvent(ctx, caseId, loaded, eventId);
  loaded = resolved.loaded;
  const event = resolved.event;
  const { reported } = await loadScopedEvents(ctx, caseId, loaded);
  // The focal event is the analyst's own choice; its neighbours are the ones the report shows.
  const others = reported.forensicTimeline.filter((e) => e.id !== event.id);
  const contextEvents = selectContextEvents([...others, event], event);

  const renderEv = (e: ForensicEvent, focal = false): string =>
    `[${e.id}]${focal ? " *** FOCAL EVENT ***" : ""} ${e.timestamp || "(undated)"} [${e.severity}]` +
    ` ${promptRowText(e, PROMPT_DESCRIPTION_WIDE_MAX)}` +
    renderActionTags(e, plainPromptDescription(e.description, PROMPT_DESCRIPTION_WIDE_MAX)) +
    renderFoldSuffix(e) +
    (e.asset ? ` | asset: ${e.asset}` : "") +
    (e.processName ? ` | process: ${e.processName}` : "") +
    (e.parentName ? ` | parent: ${e.parentName}` : "") +
    (e.sha256 ? ` | sha256: ${e.sha256.slice(0, 16)}…` : "") +
    (e.path ? ` | path: ${e.path}` : "") +
    (e.mitreTechniques.length ? ` | MITRE: ${e.mitreTechniques.join(", ")}` : "");

  const findingsText =
    reported.findings
      .slice(0, 50)
      .map((f) => `[${f.severity}] ${f.title}`)
      .join("\n") || "(none)";
  const aliasIndex = await loadCtxAliasIndex(ctx.opts, caseId);
  const contextBlock = buildSynthesisContext(
    reported,
    [event, ...contextEvents],
    await ctx.getKevCatalog(),
    aliasIndex,
  );

  const userPrompt =
    contextBlock +
    `CASE FINDINGS (summary):\n${findingsText}\n\n` +
    `ATTACKER PATH: ${loaded.attackerPath || "(not reconstructed)"}\n\n` +
    `FOCAL EVENT TO EXPLAIN:\n${fenceEvidence("event", renderEv(event, true))}\n\n` +
    `CONTEXT EVENTS (nearby / same asset):\n` +
    fenceEvidence("events", contextEvents.map((e) => renderEv(e)).join("\n") || "(no context events)") +
    `\n\nExplain the focal event as JSON.`;

  return callAiJson(
    ctx,
    caseId,
    loaded,
    provider,
    "explain-event",
    getExplainEventPrompt,
    userPrompt,
    (raw) => explainEventSchema.parse(raw),
    // #2083: a safety stop on the synthesis model retries, then answers on the fallback model.
    { safetyFallback: { task: "explain event" } },
  );
}

// Optional AI-assisted extension of deterministic FP suggestions (#227). The caller narrows the
// candidates and returned ids are validated against them, so hallucinated ids cannot be applied.
export async function suggestFalsePositiveSimilarAi(
  ctx: AiCallContext,
  caseId: string,
  anchorId: string,
  anchorLabel: string,
  candidateIds: string[],
  candidateLabels: string[],
): Promise<string[]> {
  const provider = ctx.opts.synthesisProvider ?? ctx.requireProvider("false positive suggestions");
  const loaded = await ctx.opts.stateStore.load(caseId);
  const list = candidateIds.map((id, i) => `[${id}] ${candidateLabels[i] ?? ""}`).join("\n") || "(none)";
  const userPrompt =
    `ANCHOR ITEM (just marked false positive): [${anchorId}] ${anchorLabel}\n\n` +
    `OTHER ITEMS IN THIS CASE:\n${list}\n\n` +
    "Which of the other items are likely the same false-positive pattern?";
  const valid = new Set(candidateIds);
  return callAiJson(
    ctx,
    caseId,
    loaded,
    provider,
    "fp-similarity",
    getFpSimilarityPrompt,
    userPrompt,
    (raw) => fpSimilaritySchema.parse(raw).candidateIds.filter((id) => valid.has(id)),
  );
}
