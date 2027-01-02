import { withEventTechniques } from "../eventTechniques.js";
import { smallTaskProvider } from "./smallTaskModel.js";
import type { AIProvider } from "../../providers/provider.js";
import type { AssetOverridesStore } from "../assetOverrides.js";
import { buildGraphContext, DEFAULT_MAX_GRAPH_EDGES } from "../graphContext.js";
import { launchFingerprints } from "./watson/velo/launchFingerprint.js";
import {
  deployedFingerprints,
  renderPriorHuntsBlock,
  renderHuntProductivityBlock,
  vqlFingerprint,
  type HuntOutcome,
} from "../huntOutcomes.js";
import type { HuntOutcomeStore } from "../huntOutcomeStore.js";
import { reportedRunKey } from "../huntRunReport.js";
import { HUNT_PLATFORMS, type HuntPlatform } from "../huntPlatforms.js";
import {
  huntSuggestionsResponseSchema,
  sanitizeHuntSuggestions,
  renderHuntFindings,
  renderHuntIocs,
  hasHuntMaterial,
  HUNT_SUGGEST_MAX_DEFAULT,
  MAX_VQL_LEN,
  type HuntSuggestion,
} from "../huntSuggest.js";
import type { PlaybookTask } from "../playbook.js";
import {
  playbookHuntResponseSchema,
  sanitizePlaybookHuntSuggestions,
  buildTaskEndpointsMap,
  knownEndpoints,
  renderPlaybookHuntTasks,
  renderKnownEndpoints,
  renderAvailableArtifacts,
  hasPlaybookHuntMaterial,
  PLAYBOOK_HUNT_SUGGEST_MAX_DEFAULT,
  type PlaybookHuntSuggestion,
} from "../playbookHunt.js";
import { estimateTokens, remainingBudget, fitItemsToBudget } from "../promptBudget.js";
import {
  queryTranslationResponseSchema,
  sanitizeQueryTranslations,
  sanitizeInterpretation,
  renderPlatformGuide,
  renderCaseDataSources,
  type QueryTranslationResult,
} from "../queryTranslate.js";
import type { ForensicEvent, InvestigationState } from "../stateTypes.js";
import { buildSynthesisContext, selectSynthesisEvents } from "../synthSelect.js";
import { maxPromptEvents } from "../synthGroup.js";
import type { CaseFleetInventory } from "../velociraptorClientStore.js";
import { getHuntSuggestPrompt, getPlaybookHuntPrompt, getQueryTranslatePrompt } from "./prompts/index.js";
import { callAiJson, loadCtxAliasIndex, loadScopedEvents, retryPolicy } from "./aiContext.js";
import { knownUnknownsBlock, type PromptBlockContext } from "./promptBlocks.js";
import { promptRowText } from "../outcomeTag.js";
import { fenceEvidence, withEvidenceRule } from "./evidenceRule.js";

/**
 * The four AI calls that produce something the analyst RUNS (#418).
 *
 * Moved from AnalysisPipeline (see ai/caseReports.ts for the pattern). Three of them write
 * Velociraptor VQL and the fourth translates plain English into a SIEM query, but what actually
 * groups them is the feedback loop underneath: every VQL suggestion is filtered against the hunts
 * this case has already deployed, and every VQL prompt carries the hit/miss ledger so the model
 * pivots on what worked. All four are EPHEMERAL — nothing here mutates the case.
 */

/**
 * What a hunt generator needs beyond the shared AI-call seam and the derived prompt blocks — plus
 * the two stores buildFleetHuntPrompt/buildPlaybookHuntPrompt resolve canonical host identity from
 * (see `loadCtxAliasIndex` in aiContext.ts), so a suggested hunt reads a merged near-duplicate as
 * one machine.
 */
/** The read side of the durable deploy index — a local shape, so the seam stays small. */
export interface HuntFingerprintIndex {
  load(caseId: string): Promise<ReadonlySet<string>>;
}

export interface HuntContext extends PromptBlockContext {
  readonly opts: PromptBlockContext["opts"] & {
    velociraptorProvider?: AIProvider;
    lightProvider?: AIProvider; // #2593 light-task model — see smallTaskModel.ts
    huntOutcomeStore?: HuntOutcomeStore;
    /** #3208: the case's uncapped deploy index (huntFingerprintStore.ts); absent in scripts/*. */
    huntFingerprintIndex?: HuntFingerprintIndex;
    /** #3309: every hunt the analyst reported running, uncapped; absent in scripts/*. */
    huntReportedRunIndex?: HuntFingerprintIndex;
    assetOverridesStore?: AssetOverridesStore;
    velociraptorClientStore?: CaseFleetInventory;
  };
}

// The hunting feedback loop's prior-hunt outcomes for a case (#157) — [] when no store is wired
// (scripts/*) or the file is absent/corrupt, so the loop simply stays off without ever throwing.
export async function loadHuntOutcomes(ctx: HuntContext, caseId: string): Promise<HuntOutcome[]> {
  if (!ctx.opts.huntOutcomeStore) return [];
  try {
    return await ctx.opts.huntOutcomeStore.load(caseId);
  } catch {
    return [];
  }
}

/**
 * #3208: the case's durable deploy index — every deploy since the index existed, never capped. Empty
 * when no index is wired (scripts/*). A corrupt index is logged and read as empty: suggestions are a
 * soft path, so they fall back to the ledger; the fail-closed refusal is Watson's launch check.
 */
export async function loadDeployedIndex(ctx: HuntContext, caseId: string): Promise<ReadonlySet<string>> {
  if (!ctx.opts.huntFingerprintIndex) return new Set();
  try {
    return await ctx.opts.huntFingerprintIndex.load(caseId);
  } catch (e) {
    ctx.log?.warn(`[hunts] fingerprint index unreadable, using the ledger only: ${(e as Error).message}`, {
      caseId,
    });
    return new Set();
  }
}

/**
 * #3309: every run the analyst reported in the case (huntReportedRunStore.ts), never capped. Empty when
 * none is wired (scripts/*). A corrupt set is logged and read as empty: the ledger still holds the
 * newest reports, and suggestions are a soft path.
 */
export async function loadReportedRuns(ctx: HuntContext, caseId: string): Promise<ReadonlySet<string>> {
  if (!ctx.opts.huntReportedRunIndex) return new Set();
  try {
    return await ctx.opts.huntReportedRunIndex.load(caseId);
  } catch (e) {
    ctx.log?.warn(`[hunts] reported-run set unreadable, using the ledger only: ${(e as Error).message}`, {
      caseId,
    });
    return new Set();
  }
}

/**
 * Drop any suggestion that already ran on this case (#157) — the deterministic guarantee that a hunt
 * the analyst already deployed is never re-proposed (the "PRIOR HUNTS" prompt block is the soft
 * signal; this is the hard one). Two sources, unioned (#3208): the hunt-outcome ledger (capped at
 * DFIR_HUNT_OUTCOME_MAX, kept because an index write can fail) and the uncapped deploy index. A
 * suggestion is dropped when (a) its VQL is in the ledger, (b) any fleet key of its VQL (primary or
 * canonical, so a comment-only variant too) is in the index, or (c) it targets a host and that
 * host's collection key is in the index. Bundles contribute no fingerprint and exclude nothing.
 * #3309: (d) the analyst reported running that VQL (the uncapped reported-run set, `vql:` keys only).
 */
export function excludeDeployedHunts<T extends { vql: string; targetHost?: string }>(
  suggestions: T[],
  outcomes: readonly HuntOutcome[],
  indexed: ReadonlySet<string> = new Set(),
  reported: ReadonlySet<string> = new Set(),
): T[] {
  const ledger = deployedFingerprints(outcomes);
  if (!ledger.size && !indexed.size && !reported.size) return suggestions;
  const ran = (s: T): boolean =>
    ledger.has(vqlFingerprint(s.vql)) ||
    reported.has(reportedRunKey("vql", s.vql)) ||
    launchFingerprints(s.vql).some((k) => indexed.has(k)) ||
    (!!s.targetHost?.trim() && launchFingerprints(s.vql, s.targetHost).some((k) => indexed.has(k)));
  return suggestions.filter((s) => !ran(s));
}

/**
 * #3207: the VQL sanitizers drop empty and over-cap answers silently (an over-cap query is never cut);
 * say how many, the same way the language hunts' noteDropped does, so a runaway model shows up.
 */
function noteUnusableVql(ctx: HuntContext, caseId: string, answers: readonly { vql: string }[]): void {
  const dropped = answers.filter((s) => {
    const vql = String(s.vql ?? "").trim();
    return !vql || vql.length > MAX_VQL_LEN;
  }).length;
  if (dropped > 0)
    ctx.log?.warn(
      `[hunts] dropped ${dropped} of ${answers.length} VQL hunt answer(s): empty or over the length cap`,
      { caseId },
    );
}

/** The fleet and technique hunts' shared parse step: log unusable answers, then sanitize. */
const parseFleetHunts =
  (ctx: HuntContext, caseId: string, limit: number) =>
  (raw: unknown): HuntSuggestion[] => {
    const answers = huntSuggestionsResponseSchema.parse(raw).suggestions;
    noteUnusableVql(ctx, caseId, answers);
    return sanitizeHuntSuggestions(answers, limit);
  };

/** The regenerate hook shared by the two hunt calls the analyst can ask for a different take on. */
const excludeNote = (excludeVql?: string): string =>
  excludeVql
    ? `ALREADY SUGGESTED (this VQL was already shown to the analyst — generate something DIFFERENT that investigates from a different angle or uses different VQL plugins):\n${excludeVql}\n\n`
    : "";

/**
 * The VQL generators prefer the narrow velociraptorProvider when one is configured, then the
 * analyst's light-task model (#2593), then the strong synthesis model — smallTaskModel.ts owns the
 * order. (translateQuery deliberately skips the VQL-tuned model — it spans many query languages.)
 */
const huntProvider = (ctx: HuntContext, label: string): AIProvider =>
  smallTaskProvider(ctx.opts, "vql-hunt") ?? ctx.requireProvider(label);

/** Slack for the JSON scaffolding around the blocks each hunt prompt's overhead estimate counts. */
const HUNT_OVERHEAD_SLACK_TOKENS = 300;

/**
 * The tail all three hunt-suggestion calls share (#453): one retried, restore-wrapped model call,
 * then the caller's own parse+sanitize, then the #157 exclusion of hunts already deployed.
 *
 * The exclusion is applied HERE rather than by each caller because it is the step easiest to forget
 * and the one whose absence is invisible — a re-suggested hunt looks like a fine suggestion.
 */
async function callHuntModel<T extends { vql: string }>(
  ctx: HuntContext,
  caseId: string,
  loaded: InvestigationState,
  provider: AIProvider,
  kind: "suggest-hunts" | "hunt-technique" | "suggest-playbook-hunts",
  systemPrompt: () => string,
  userPrompt: string,
  outcomes: readonly HuntOutcome[],
  parse: (raw: unknown) => T[],
): Promise<T[]> {
  const indexed = await loadDeployedIndex(ctx, caseId); // #3208: once per call, next to the ledger
  const reported = await loadReportedRuns(ctx, caseId); // #3309
  return callAiJson(ctx, caseId, loaded, provider, kind, systemPrompt, userPrompt, (raw) =>
    excludeDeployedHunts(parse(raw), outcomes, indexed, reported),
  );
}

/**
 * Trim the timeline so the whole prompt fits the model context — every other block is fixed
 * overhead. Re-selects (rather than truncating) for the smaller count so the events that survive
 * stay the most important ones.
 */
function renderHuntTimeline(
  scoped: ForensicEvent[],
  max: number,
  renderEvent: (e: ForensicEvent) => string,
  systemPrompt: string,
  overheadText: string,
): string {
  let events = selectSynthesisEvents(scoped, max);
  const overhead =
    estimateTokens(withEvidenceRule(systemPrompt)) +
    estimateTokens(overheadText) +
    HUNT_OVERHEAD_SLACK_TOKENS;
  const fit = fitItemsToBudget(events, renderEvent, remainingBudget(overhead));
  if (fit < events.length) events = selectSynthesisEvents(scoped, fit);
  return fenceEvidence("timeline", events.map(renderEvent).join("\n") || "(no events yet)");
}

/**
 * The two feedback blocks, derived from one read of the hunt outcome ledger.
 *
 * `prior` is the per-hunt signal (#157) — what hit, what missed — so the model pivots on productive
 * hunts and avoids repeating dead ones. `productivity` is the aggregate one (#72): the hit-rate by
 * pivot class (hash/process/path/network/registry), so the model biases toward classes that have
 * found evidence rather than only avoiding exact repeats.
 */
function huntFeedbackBlocks(outcomes: HuntOutcome[]): { prior: string; productivity: string } {
  return {
    prior: renderPriorHuntsBlock(outcomes),
    productivity: renderHuntProductivityBlock(outcomes),
  };
}

/**
 * The fleet-hunt prompt: every grounding block, then the timeline trimmed to whatever budget is left.
 *
 * `leading` is built once and used twice — as the prompt's own prefix and as part of the overhead
 * the timeline has to fit around. Estimating those separately would size the budget against a
 * prompt that was never assembled.
 */
async function buildFleetHuntPrompt(
  ctx: HuntContext,
  caseId: string,
  loaded: InvestigationState,
  scoped: ForensicEvent[],
  outcomes: HuntOutcome[],
  opts?: { excludeVql?: string },
): Promise<string> {
  const feedback = huntFeedbackBlocks(outcomes);
  const findingsText = renderHuntFindings(loaded.findings);
  const iocText = renderHuntIocs(loaded.iocs);
  // Derived, not read straight off the stored table (#893): the techniques a deterministic importer
  // carries live on its EVENTS and are no longer persisted, so an import-only case would offer the
  // model "(none)" to pivot from. Built over `scoped` for the same reason the timeline block below
  // is — the hunt is proposed against the events actually in play.
  const techText =
    withEventTechniques({ ...loaded, forensicTimeline: scoped })
      .mitreTechniques.map((t) => `${t.id} ${t.name}`)
      .join(", ") || "(none)";
  const aliasIndex = await loadCtxAliasIndex(ctx.opts, caseId);
  const contextBlock = buildSynthesisContext(loaded, scoped, await ctx.getKevCatalog(), aliasIndex);
  // Causal grounding (#124): serialize the deterministic evidence-chain graph — process spawn
  // chains, file lineage, lateral-movement edges — so the model hunts the RELATIONSHIP (the
  // parent→child chain, the binary/account that moved between hosts) fleet-wide, not just the leaf
  // indicator. The flat timeline drops processName/parentName; the graph carries them. Built from
  // the SAME scoped+legitimate-filtered events as the rest of the prompt; "" when there are no edges.
  const graphBlock = buildGraphContext(
    { ...loaded, forensicTimeline: scoped },
    { maxEdges: DEFAULT_MAX_GRAPH_EDGES },
  );
  // Known unknowns (#165): the gaps in the story (silent windows, uncovered ATT&CK phases, likely-
  // next techniques) so suggested hunts target what's MISSING, not just re-confirm what's known.
  const unknownsBlock = await knownUnknownsBlock(ctx, loaded, scoped, caseId);

  const leading = feedback.prior + feedback.productivity + contextBlock + unknownsBlock + graphBlock;
  const timelineText = renderHuntTimeline(
    scoped,
    maxPromptEvents(),
    (e) => `[${e.timestamp || "(undated)"}] [${e.severity}] ${promptRowText(e)}`,
    getHuntSuggestPrompt(),
    leading + findingsText + iocText + techText + (loaded.attackerPath || ""),
  );

  return (
    leading +
    `ATTACKER PATH: ${loaded.attackerPath || "(not reconstructed)"}\n\n` +
    `ATT&CK TECHNIQUES: ${techText}\n\n` +
    `FINDINGS:\n${findingsText}\n\n` +
    `PIVOTABLE INDICATORS:\n${iocText}\n\n` +
    `FORENSIC TIMELINE (${scoped.length} in-scope events):\n${timelineText}\n\n` +
    excludeNote(opts?.excludeVql) +
    `Propose the fleet-hunts as JSON.`
  );
}

/**
 * The per-task playbook-hunt prompt.
 *
 * This call hunts PER TASK — grounded by the tasks, findings, IOCs and endpoints — so it does NOT
 * need the full synthesis timeline. A smaller stratified sample keeps the signal while cutting the
 * prompt (the timeline dominates it). A leaner prompt is faster and cheaper, and shrinks the window
 * for a transient provider transport failure on a long generation. Tune via DFIR_PBHUNT_MAX_EVENTS
 * (default 120, well below synthesis's 300).
 */
async function buildPlaybookHuntPrompt(
  ctx: HuntContext,
  caseId: string,
  loaded: InvestigationState,
  scoped: ForensicEvent[],
  outcomes: HuntOutcome[],
  text: { tasksText: string; endpointsText: string; artifactsText: string; excludeVql?: string },
): Promise<string> {
  const feedback = huntFeedbackBlocks(outcomes);
  const findingsText = renderHuntFindings(loaded.findings);
  const aliasIndex = await loadCtxAliasIndex(ctx.opts, caseId);
  const contextBlock = buildSynthesisContext(loaded, scoped, await ctx.getKevCatalog(), aliasIndex);
  const leading = feedback.prior + feedback.productivity + contextBlock;
  const timelineText = renderHuntTimeline(
    scoped,
    Number(process.env.DFIR_PBHUNT_MAX_EVENTS) || 120,
    (e) =>
      `[${e.timestamp || "(undated)"}] [${e.severity}]${e.asset ? ` <${e.asset}>` : ""} ${promptRowText(e)}`,
    getPlaybookHuntPrompt(),
    leading +
      text.tasksText +
      text.endpointsText +
      text.artifactsText +
      findingsText +
      (loaded.attackerPath || ""),
  );

  return (
    leading +
    `KNOWN ENDPOINTS (hosts — pick a targetHost ONLY from these): ${text.endpointsText}\n\n` +
    `AVAILABLE VELOCIRAPTOR ARTIFACTS (reference Artifact.<Name> ONLY if <Name> is in this list — else use a raw plugin):\n${text.artifactsText}\n\n` +
    `PLAYBOOK TASKS:\n${text.tasksText}\n\n` +
    `ATTACKER PATH: ${loaded.attackerPath || "(not reconstructed)"}\n\n` +
    `FINDINGS:\n${findingsText}\n\n` +
    `FORENSIC TIMELINE (${scoped.length} in-scope events):\n${timelineText}\n\n` +
    excludeNote(text.excludeVql) +
    `Propose the per-task hunts as JSON.`
  );
}

// Propose proactive Velociraptor VQL fleet-hunts from the synthesized findings (issue #57).
// Single text-only AI call; EPHEMERAL like ask()/executiveSummary() — it does NOT mutate state.
// The analyst reviews each hunt's VQL + rationale, then one-click deploys it through the existing
// launchHunt flow (POST /velociraptor/hunt). Returns [] without an AI call on an empty case.
export async function suggestHunts(
  ctx: HuntContext,
  caseId: string,
  opts?: { excludeVql?: string },
): Promise<HuntSuggestion[]> {
  const provider = huntProvider(ctx, "hunt suggestions");
  const loaded = await ctx.opts.stateStore.load(caseId);
  if (!hasHuntMaterial(loaded)) return []; // nothing to pivot on — don't spend a call

  const { scoped, reported } = await loadScopedEvents(ctx, caseId, loaded);

  const outcomes = await loadHuntOutcomes(ctx, caseId);
  const userPrompt = await buildFleetHuntPrompt(ctx, caseId, reported, scoped, outcomes, opts);

  const limit = Number(process.env.DFIR_HUNT_SUGGEST_MAX) || HUNT_SUGGEST_MAX_DEFAULT;
  return callHuntModel(
    ctx,
    caseId,
    loaded,
    provider,
    "suggest-hunts",
    getHuntSuggestPrompt,
    userPrompt,
    outcomes,
    parseFleetHunts(ctx, caseId, limit),
  );
}

// Targeted hunt for ONE ATT&CK technique the adversary-emulation panel flagged as a likely next
// move (issue #121). Unlike suggestHunts (findings-driven), this is technique-DRIVEN: the technique
// has NOT been observed yet — the analyst wants VQL to detect it proactively if a lookalike actor
// brings it here. Reuses the fleet-hunt system prompt + schema + sanitizer + deploy flow, with a
// technique-focused user prompt grounded in the case's pivotable IOCs. EPHEMERAL like suggestHunts()
// — no state change. Works on ANY case (the technique is by definition not in the timeline).
export async function suggestTechniqueHunts(
  ctx: HuntContext,
  caseId: string,
  techniqueId: string,
  techniqueName?: string,
): Promise<HuntSuggestion[]> {
  const provider = huntProvider(ctx, "technique hunt");
  const id = String(techniqueId || "")
    .trim()
    .toUpperCase();
  if (!/^T\d{4}(?:\.\d{3})?$/.test(id)) return []; // not a technique id — nothing to hunt
  const loaded = await ctx.opts.stateStore.load(caseId);
  const { reported } = await loadScopedEvents(ctx, caseId, loaded);
  const iocText = renderHuntIocs(reported.iocs);
  const label = techniqueName ? `${id} (${techniqueName})` : id;
  const outcomes = await loadHuntOutcomes(ctx, caseId); // #157 feedback loop (exclude + prior-hunts context)
  const feedback = huntFeedbackBlocks(outcomes);
  const userPrompt =
    feedback.prior +
    feedback.productivity +
    `Focus EXCLUSIVELY on ONE ATT&CK technique the analyst wants to hunt for proactively across the fleet:\n` +
    `  ${label}\n\n` +
    `This technique has NOT yet been observed in this case. A group whose tradecraft resembles this case is known ` +
    `to use it, so the goal is to DETECT it on any enrolled endpoint if it is being used here but missed.\n\n` +
    `Propose 1–3 CLIENT-side Velociraptor VQL hunts that surface this technique's tradecraft generally (not tied to ` +
    `one host). Where relevant, pivot on these case indicators, but do not depend on them:\n` +
    `PIVOTABLE INDICATORS:\n${iocText}\n\n` +
    `Set every suggestion's mitreTechniques to ["${id}"]. Propose the hunt(s) as JSON.`;
  const limit = Number(process.env.DFIR_HUNT_SUGGEST_MAX) || HUNT_SUGGEST_MAX_DEFAULT;
  return callHuntModel(
    ctx,
    caseId,
    loaded,
    provider,
    "hunt-technique",
    getHuntSuggestPrompt,
    userPrompt,
    outcomes,
    parseFleetHunts(ctx, caseId, limit),
  );
}

// Propose a Velociraptor hunt for each ENDPOINT-related PLAYBOOK task (issue #70). Single text-only
// AI call; EPHEMERAL like suggestHunts() — it does NOT mutate state. The deploy MODE is decided here
// deterministically from the case's observed endpoints: a task tied to exactly one host → a single
// client COLLECTION on it; otherwise → a fleet HUNT. The playbook `tasks` are passed in by the route
// (the pipeline has no PlaybookStore). Returns [] without an AI call when there's no endpoint task.
export async function suggestPlaybookHunts(
  ctx: HuntContext,
  caseId: string,
  tasks: PlaybookTask[],
  availableArtifacts: string[] = [],
  opts?: { excludeVql?: string },
): Promise<PlaybookHuntSuggestion[]> {
  const provider = huntProvider(ctx, "playbook hunt suggestions");
  const loaded = await ctx.opts.stateStore.load(caseId);
  if (!hasPlaybookHuntMaterial(loaded, tasks)) return []; // empty/closed playbook → don't spend a call

  const { scoped, reported } = await loadScopedEvents(ctx, caseId, loaded);

  // Built here, not in the prompt builder: this is both the grounding AND the sanitizer's
  // allow-list, and an invented targetHost must be rejected against the set the prompt offered.
  const endpointsByTaskId = buildTaskEndpointsMap(loaded, tasks);
  const endpoints = knownEndpoints(loaded);
  const outcomes = await loadHuntOutcomes(ctx, caseId); // #157 feedback loop (exclude + prior-hunts context)
  const userPrompt = await buildPlaybookHuntPrompt(ctx, caseId, reported, scoped, outcomes, {
    tasksText: renderPlaybookHuntTasks(tasks, endpointsByTaskId),
    endpointsText: renderKnownEndpoints(endpoints),
    // The server's REAL CLIENT artifacts (passed in by the route) — the model may reference an
    // Artifact.<Name> only from this list (otherwise it hallucinates a name that won't compile).
    artifactsText: renderAvailableArtifacts(
      availableArtifacts,
      Number(process.env.DFIR_PBHUNT_MAX_ARTIFACTS) || 150,
    ),
    excludeVql: opts?.excludeVql,
  });

  const limit = Number(process.env.DFIR_PBHUNT_SUGGEST_MAX) || PLAYBOOK_HUNT_SUGGEST_MAX_DEFAULT;
  return callHuntModel(
    ctx,
    caseId,
    loaded,
    provider,
    "suggest-playbook-hunts",
    getPlaybookHuntPrompt,
    userPrompt,
    outcomes,
    (raw) => {
      const answers = playbookHuntResponseSchema.parse(raw).suggestions;
      // Non-endpoint tasks are dropped by design, so only endpoint answers count as unusable.
      noteUnusableVql(
        ctx,
        caseId,
        answers.filter((s) => s.endpointRelated),
      );
      return sanitizePlaybookHuntSuggestions(answers, endpointsByTaskId, endpoints, limit);
    },
  );
}

// Translate a free-text analyst request into a runnable hunting query per platform (issue #100).
// Unlike suggestHunts (findings-driven proposals), this is analyst-DRIVEN: the request is plain
// English ("PowerShell downloading a file and executing it") and the model maps that intent onto
// each requested platform's real schema. EPHEMERAL like ask()/suggestHunts() — no state change.
// Works on an empty case (the analyst may translate before any evidence is imported); the case's
// known data sources + pivotable IOCs are passed only as light grounding. Uses the analyst's
// light-task model when set (#2593), else the strong synthesisProvider — this spans MANY query languages (KQL/SPL/ES|QL/
// Sigma/…) in one call, so the broad general model follows the multi-platform instruction far better
// than the narrow VQL-tuned velociraptorProvider (which biases toward VQL and ignores the rest).
export async function translateQuery(
  ctx: HuntContext,
  caseId: string,
  request: string,
  platforms?: readonly HuntPlatform[],
): Promise<QueryTranslationResult> {
  const provider =
    smallTaskProvider(ctx.opts, "query-translation") ?? ctx.requireProvider("query translation");
  const loaded = await ctx.opts.stateStore.load(caseId);

  // The caller's requested subset, intersected with the canonical platform set; empty → all.
  const requested = (platforms ?? []).filter((p): p is HuntPlatform =>
    (HUNT_PLATFORMS as readonly string[]).includes(p),
  );
  const targets: HuntPlatform[] = requested.length ? [...new Set(requested)] : [...HUNT_PLATFORMS];

  const sourcesText = renderCaseDataSources(loaded);
  const { reported } = await loadScopedEvents(ctx, caseId, loaded);
  const iocText = renderHuntIocs(reported.iocs);
  const guide = renderPlatformGuide(targets);

  const userPrompt =
    `KNOWN CASE DATA SOURCES (the tools/log sources this investigation already has data from):\n${sourcesText}\n\n` +
    `PIVOTABLE INDICATORS observed in this case (use these exact values when the request refers to "this" host/IP/hash/etc.):\n${iocText}\n\n` +
    `TARGET PLATFORMS (emit one query per key, grounded in the schema shown):\n${guide}\n\n` +
    `ANALYST REQUEST: ${request.trim()}\n\nTranslate it as JSON.`;

  const { retries, backoffMs } = retryPolicy(ctx);
  return ctx.withRetry(
    caseId,
    "translate-query",
    async () => {
      const parsed = await ctx.analyzeRestored(
        caseId,
        loaded,
        provider,
        { systemPrompt: getQueryTranslatePrompt(), userPrompt, images: [] },
        "translate-query",
      );
      const { interpretation, queries } = queryTranslationResponseSchema.parse(parsed);
      return {
        interpretation: sanitizeInterpretation(interpretation),
        queries: sanitizeQueryTranslations(queries, targets),
      };
    },
    retries,
    backoffMs,
  );
}
