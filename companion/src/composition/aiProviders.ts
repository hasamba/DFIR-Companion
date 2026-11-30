/**
 * AI model factories and the runtime pipeline wiring — the "build X from env" half of what
 * server.ts used to hold (#416, following #409's integration factories into this directory).
 *
 * Everything here is a CONSTRUCTOR CALL over `process.env`: no network, no I/O, no domain logic.
 * That is why it could move ahead of the stateful blocks — there is no lifecycle to get wrong.
 * `buildProvider()` in particular is deliberately re-read per call (Settings → Diagnostics rebuilds
 * a provider from the CURRENT env to test connectivity), so these must stay functions, not consts.
 *
 * Re-exported from server.ts, because scripts/{reanalyze,synthesize,deep-pass,verify-ai}.ts and the
 * provider wiring tests import them from `src/server.js`.
 */
import { dirname, join } from "node:path";
import { HuntProfileNames } from "../analysis/huntMaskNames.js";
import { HuntClientLinkStore } from "../analysis/huntClientLink.js";
import { HuntInventoryStore } from "../analysis/huntInventoryStore.js";
import { ClientProfileStore } from "../analysis/clientProfileStore.js";
import { IocAttributionStore } from "../analysis/iocAttributionStore.js";
import type { CaseStore } from "../storage/caseStore.js";
import { VeloHuntStore } from "../analysis/veloHuntStore.js";
import { StateStore as StateStoreImpl } from "../analysis/stateStore.js";
import { AnalysisPipeline as AnalysisPipelineImpl } from "../analysis/pipeline.js";
import { makeImageLoader } from "../analysis/imageLoader.js";
import { ProviderError } from "../providers/provider.js";
import type { AIProvider as AnalyzeProvider } from "../providers/provider.js";
import { AI_ROLE_SOURCES, DEFAULT_VELO_MODEL, resolveAiRoleSetting, visionEnv } from "../config/aiEnv.js";
import { OpenAIProvider } from "../providers/openai.js";
import { OpenRouterProvider } from "../providers/openrouter.js";
import { OllamaCloudProvider } from "../providers/ollama.js";
import { LiteLlmProvider } from "../providers/litellm.js";
import { AzureOpenAIProvider } from "../providers/azure.js";
import { GeminiProvider } from "../providers/gemini.js";
import { AnthropicProvider } from "../providers/anthropic.js";
import { BedrockProvider } from "../providers/bedrock.js";
import { ClaudeCodeProvider } from "../providers/claudeCode.js";
import { CodexProvider } from "../providers/codex.js";
import { contextTokens as resolveContextTokens } from "../analysis/promptBudget.js";
import { FalsePositiveStore } from "../analysis/falsePositive.js";
import { AssetOverridesStore } from "../analysis/assetOverrides.js";
import { HostDuplicateDismissalStore } from "../analysis/hostDuplicateDismissals.js";
import { EvidenceAttestationStore } from "../analysis/evidenceAttestationStore.js";
import { ScopeStore } from "../analysis/scope.js";
import { AnonControlStore } from "../analysis/anonControl.js";
import { CustomEntitiesStore } from "../analysis/anonEntities.js";
import { DiscoveredEntitiesStore } from "../analysis/anonDiscovered.js";
import { AnonMapStore } from "../analysis/anonMap.js";
import { WatsonChatStore } from "../analysis/ai/watson/chatStore.js";
import { WatsonRosterNames } from "../analysis/ai/watson/rosterNames.js";
import { PresidioPendingStore } from "../analysis/presidioPending.js";
import { AiAuthoredTextStore } from "../analysis/aiAuthoredText.js";
import { SynthMetaStore } from "../analysis/synthMeta.js";
import { AiCostStore } from "../analysis/aiCost.js";
import { CorrelationProfileStore } from "../analysis/correlationProfile.js";
import { CaseMainSourceStore } from "../analysis/caseMainSourceStore.js";
import { NotebookStore } from "../analysis/notebookStore.js";
import { HypothesisStore } from "../analysis/hypothesisStore.js";
import { FindingTaskStore } from "../analysis/findingTaskStore.js";
import { LearnedPatternStore } from "../analysis/learnedPatternStore.js";
import { SourceTrustStore } from "../analysis/sourceTrustStore.js";
import { PlaybookStore } from "../analysis/playbookStore.js";
import { ImportMetaStore } from "../analysis/importMeta.js";
import { CloudCoverageStore } from "../analysis/cloudCoverage.js";
import { AiControlStore } from "../analysis/aiControl.js";
import { HuntOutcomeStore } from "../analysis/huntOutcomeStore.js";
import { TagsStore } from "../analysis/tags.js";
import { CommentsStore } from "../analysis/comments.js";
import { HostScopeStore } from "../analysis/hostScopeStore.js";
import { DwellWindowStore } from "../analysis/dwellWindowStore.js";
import { SuperTimelineStore } from "../analysis/superTimelineStore.js";
import type { BulkImportSink } from "../analysis/ingest/velociraptorBulk.js";
import { AuthObservationStore } from "../analysis/authObservationStore.js";
import { CloudStateStore } from "../analysis/cloudStateStore.js";
import { CloudRecordStore } from "../analysis/cloudRecordStore.js";
import { sigmaGrader } from "./sigmaRules.js";
import { IocAliasStore } from "../analysis/iocAlias.js";
import type { KevStore } from "../analysis/kevStore.js";
import type { ClockSkewStore } from "../analysis/clockSkewStore.js";
import type { IncidentTypeStore } from "../analysis/incidentTypeStore.js";
import type { SecondOpinionStore } from "../analysis/secondOpinionStore.js";
import { FindingSeverityRestoreStore } from "../analysis/findingSeverityRestore.js";
import type { StateLock } from "../analysis/stateLock.js";
import type { AnalysisRunStore } from "../analysis/analysisRunStore.js";
import type { OperationalMetricsStore } from "../analysis/operationalMetrics.js";
import type { SafetyStopCapture } from "../analysis/ai/safetyStopCapture.js";
import type { InvestigationState } from "../analysis/stateTypes.js";
import type { Logger } from "../logging/logger.js";

export interface ProviderParams {
  provider?: string;
  model?: string;
  apiKey?: string;
  imageDetail?: "high" | "low" | "auto";
  timeoutMs?: number;
  maxTokens?: number;
  // The model's context window (tokens) for the provider's pre-flight guard. Defaults from
  // DFIR_AI_CONTEXT_TOKENS (or 128000) so an oversized prompt is trimmed/clearly-errored.
  contextTokens?: number;
  // Override the provider's API base URL. Required for a self-hosted LiteLLM proxy
  // (and any OpenAI-compatible local endpoint); each provider keeps its own default
  // when this is unset. Empty string is treated as unset.
  baseUrl?: string;
  // #3111: DFIR_AI_AZURE_API_VERSION for the azure provider. Unset → read from process.env.
  azureApiVersion?: string;
}

// Build a provider from explicit params (so callers can build more than one,
// e.g. a cheap extraction model + a stronger synthesis model).
export function buildProviderFrom(params: ProviderParams): AnalyzeProvider | undefined {
  const name = params.provider;
  if (!name) return undefined;
  const model = params.model ?? "";
  const apiKey = params.apiKey ?? "";
  const imageDetail = params.imageDetail ?? "high";
  // Empty string → undefined so each provider falls back to its built-in default.
  const baseUrl = params.baseUrl?.trim() || undefined;
  // Strong models over a large timeline can take MINUTES, not seconds — make the request timeout
  // tunable, and default it high enough that an ordinary case completes. 900s, not the old 180s:
  // the CLI-backed providers (claude-code, codex) are local agent processes rather than completion
  // APIs, and a real synthesis over a few hundred events routinely runs 5–10 minutes. At 180s every
  // such run died at exactly the timeout, which reads as "the CLI is broken" when it is not.
  const timeoutMs = params.timeoutMs ?? (Number(process.env.DFIR_AI_TIMEOUT_MS) || 900_000);
  // Bound completion tokens. Without this, OpenRouter reserves the model's full max
  // output for its per-request credit check and can 402 a large request (e.g. THOR
  // synthesis) even when the account has credits. Tunable via DFIR_AI_MAX_TOKENS.
  const maxTokens = params.maxTokens ?? (Number(process.env.DFIR_AI_MAX_TOKENS) || 16000);
  // Context window for the pre-flight guard — same default the pipeline budgets against, so
  // a too-big prompt is trimmed by the pipeline and, as a backstop, caught here before the API.
  const contextTokens = params.contextTokens ?? resolveContextTokens();
  const openAiOpts = { apiKey, model, baseUrl, imageDetail, timeoutMs, maxTokens, contextTokens };
  const apiVersion = params.azureApiVersion ?? process.env.DFIR_AI_AZURE_API_VERSION;
  // #3111: only the selected provider is built. Building every provider with the selected role's base
  // URL let one provider's constructor reject a URL meant for another, and stop the server starting.
  // #3159: no constructor rejects a base URL now; each provider refuses a bad one when a call is made.
  const factories: Record<string, () => AnalyzeProvider> = {
    openai: () => new OpenAIProvider(openAiOpts),
    openrouter: () => new OpenRouterProvider(openAiOpts),
    ollama: () => new OllamaCloudProvider(openAiOpts),
    litellm: () => new LiteLlmProvider(openAiOpts),
    azure: () => new AzureOpenAIProvider({ ...openAiOpts, apiVersion }),
    gemini: () => new GeminiProvider({ apiKey, model, baseUrl, timeoutMs, maxTokens }),
    anthropic: () => new AnthropicProvider({ apiKey, model, baseUrl, timeoutMs, maxTokens }),
    // #3112: region and profile are machine-wide AWS settings; the key (a Bedrock API key) and base
    // URL (an endpoint override) resolve per role like every other provider. Built lazily: no I/O.
    bedrock: () =>
      new BedrockProvider({
        apiKey,
        model,
        baseUrl,
        timeoutMs,
        maxTokens,
        // AWS CLI order: AWS_REGION, then AWS_DEFAULT_REGION (the JS SDK reads only the first), then the profile.
        region:
          process.env.DFIR_AI_BEDROCK_REGION?.trim() ||
          process.env.AWS_REGION?.trim() ||
          process.env.AWS_DEFAULT_REGION?.trim() ||
          undefined,
        profile: process.env.DFIR_AI_BEDROCK_PROFILE?.trim() || undefined,
      }),
    "claude-code": () =>
      new ClaudeCodeProvider({ model, timeoutMs, bin: process.env.DFIR_AI_CLAUDE_CODE_BIN }),
    codex: () => new CodexProvider({ model, timeoutMs, bin: process.env.DFIR_AI_CODEX_BIN }),
  };
  const factory = Object.hasOwn(factories, name) ? factories[name] : undefined;
  if (!factory) throw new ProviderError(`unknown provider: ${name}`, "other");
  return factory();
}

export function buildProvider(env: NodeJS.ProcessEnv = process.env): AnalyzeProvider | undefined {
  // Vision/screenshot model — DFIR_VISION_* (legacy DFIR_AI_* still honored via visionEnv).
  return buildProviderFrom({
    provider: visionEnv(env, "PROVIDER"),
    model: visionEnv(env, "MODEL"),
    apiKey: resolveAiRoleSetting(env, "vision", "KEY"),
    baseUrl: resolveAiRoleSetting(env, "vision", "BASE_URL"),
    imageDetail: visionEnv(env, "IMAGE_DETAIL") as "high" | "low" | "auto" | undefined,
    azureApiVersion: env.DFIR_AI_AZURE_API_VERSION,
  });
}

// Synthesis model: dedicated DFIR_AI_SYNTH_* vars, falling back to the main model.
export function buildSynthesisProvider(
  env: NodeJS.ProcessEnv = process.env,
  modelOverride?: string,
): AnalyzeProvider | undefined {
  // Text model — DFIR_AI_SYNTH_*, falling back to the vision model's config (DFIR_VISION_*, legacy
  // DFIR_AI_* via visionEnv) when a dedicated synth var is unset.
  return buildProviderFrom({
    provider: AI_ROLE_SOURCES.synthesis.provider(env),
    model: modelOverride ?? env.DFIR_AI_SYNTH_MODEL ?? visionEnv(env, "MODEL"),
    apiKey: resolveAiRoleSetting(env, "synthesis", "KEY"),
    baseUrl: resolveAiRoleSetting(env, "synthesis", "BASE_URL"),
    imageDetail: visionEnv(env, "IMAGE_DETAIL") as "high" | "low" | "auto" | undefined,
    azureApiVersion: env.DFIR_AI_AZURE_API_VERSION,
  });
}

// Fallback synthesis model (#1734): the model synthesis switches to when the synthesis model's safety
// filter stops an answer. Opt-in — DFIR_AI_SYNTH_FALLBACK_MODEL IS the switch. A blank provider runs
// on the synthesis provider AND inherits the synthesis role's key/base URL; a named provider resolves
// its own like any role (own value → that provider's saved value → vision). Naming the synthesis
// model itself is refused: falling back to the model that just stopped cannot help. Pure in the env.
export interface SynthesisFallbackConfig {
  provider: string;
  model: string;
  label: string;
  apiKey: string | undefined;
  baseUrl: string | undefined;
}

export function synthesisFallbackConfig(env: NodeJS.ProcessEnv): SynthesisFallbackConfig | undefined {
  const model = env.DFIR_AI_SYNTH_FALLBACK_MODEL?.trim();
  if (!model) return undefined;
  // The provider and model synthesis REALLY runs on: a blank synthesis field means "same as vision"
  // in Settings, and a blank synthesis provider leaves synthesis on the vision provider at runtime.
  const synthProvider = env.DFIR_AI_SYNTH_PROVIDER?.trim() || visionEnv(env, "PROVIDER")?.trim();
  const ownProvider = env.DFIR_AI_SYNTH_FALLBACK_PROVIDER?.trim();
  const provider = ownProvider || synthProvider;
  if (!provider) return undefined;
  const synthModel = env.DFIR_AI_SYNTH_MODEL?.trim() || visionEnv(env, "MODEL")?.trim();
  if (provider.toLowerCase() === synthProvider?.toLowerCase() && model === synthModel) return undefined;
  // One resolution rule for the running fallback, the model picker and the key migration.
  return {
    provider,
    model,
    label: model,
    apiKey: resolveAiRoleSetting(env, "synthesis-fallback", "KEY"),
    baseUrl: resolveAiRoleSetting(env, "synthesis-fallback", "BASE_URL"),
  };
}

export function buildSynthesisFallbackProvider(): { provider: AnalyzeProvider; label: string } | undefined {
  const cfg = synthesisFallbackConfig(process.env);
  if (!cfg) return undefined;
  const provider = buildProviderFrom({
    provider: cfg.provider,
    model: cfg.model,
    apiKey: cfg.apiKey,
    baseUrl: cfg.baseUrl,
  });
  return provider ? { provider, label: cfg.label } : undefined;
}

// Second-opinion model (issue #116): a DEDICATED, DIFFERENT model for the on-demand QA cross-check.
// Returns undefined UNLESS DFIR_AI_SECOND_OPINION_MODEL is set — that env var IS the opt-in, and its
// absence disables the feature (route 501, dashboard button hidden). Recommend a model from a
// DIFFERENT provider than the primary synthesis model so the opinion is genuinely independent; the
// key/provider/baseUrl fall back to the main AI config so it works out of the box on one account.
export function buildSecondOpinionProvider(): AnalyzeProvider | undefined {
  const model = process.env.DFIR_AI_SECOND_OPINION_MODEL?.trim();
  if (!model) return undefined;
  return buildProviderFrom({
    provider: AI_ROLE_SOURCES["second-opinion"].provider(process.env),
    model,
    apiKey: resolveAiRoleSetting(process.env, "second-opinion", "KEY"),
    baseUrl: resolveAiRoleSetting(process.env, "second-opinion", "BASE_URL"),
  });
}

// Referee for the second-opinion verdicts (#1466). The reconcile pass used to run on model B, so B
// judged its own disagreements with A. Now: blank/"same-as-a" → model A referees (the default —
// resolved by the run, which owns the A provider); "same-as-b" → model B; any other value → a third
// model built like the other roles, with vision-config fallbacks. Pure in the env so it is testable.
export type ReconcileReferee =
  { kind: "a" } | { kind: "b" } | { kind: "custom"; label: string; provider: AnalyzeProvider | undefined };

export const RECONCILE_SAME_AS_A = "same-as-a";
export const RECONCILE_SAME_AS_B = "same-as-b";

export function resolveReconcileReferee(env: NodeJS.ProcessEnv): ReconcileReferee {
  const model = env.DFIR_AI_RECONCILE_MODEL?.trim() ?? "";
  const alias = model.toLowerCase();
  if (!model || alias === RECONCILE_SAME_AS_A) return { kind: "a" };
  if (alias === RECONCILE_SAME_AS_B) return { kind: "b" };
  return {
    kind: "custom",
    label: model,
    provider: buildProviderFrom({
      provider: AI_ROLE_SOURCES.reconcile.provider(env),
      model,
      apiKey: resolveAiRoleSetting(env, "reconcile", "KEY"),
      baseUrl: resolveAiRoleSetting(env, "reconcile", "BASE_URL"),
    }),
  };
}

// Turn the env choice into the pipeline's `referee` option. "a" → undefined (the run picks model A
// and its label); "b" → the second-opinion model; "custom" with no buildable provider → undefined
// too, so a half-configured referee degrades to the default instead of killing the feature.
export function resolveRefereeModel(
  choice: ReconcileReferee,
  modelB: { provider: AnalyzeProvider | undefined; label: string | undefined },
): { provider: AnalyzeProvider; label: string } | undefined {
  if (choice.kind === "b") {
    return modelB.provider
      ? { provider: modelB.provider, label: modelB.label ?? modelB.provider.name }
      : undefined;
  }
  if (choice.kind === "custom" && choice.provider) return { provider: choice.provider, label: choice.label };
  return undefined;
}

// Velociraptor-hunt model (issue #70): a DEDICATED model just for generating Velociraptor VQL hunts
// (suggestPlaybookHunts + suggestHunts), since many models botch VQL. Defaults to openrouter /
// anthropic/claude-haiku-latest regardless of the main/synth provider; the key falls back to the main
// AI key (so it works out of the box when the main provider is openrouter). The pipeline uses this
// over the synthesis/main provider for hunt generation only.
export { DEFAULT_VELO_PROVIDER, DEFAULT_VELO_MODEL } from "../config/aiEnv.js";
export function buildVelociraptorProvider(): AnalyzeProvider | undefined {
  return buildProviderFrom({
    provider: AI_ROLE_SOURCES.velociraptor.provider(process.env),
    model: process.env.DFIR_AI_VELO_MODEL?.trim() || DEFAULT_VELO_MODEL,
    apiKey: resolveAiRoleSetting(process.env, "velociraptor", "KEY"),
    baseUrl: resolveAiRoleSetting(process.env, "velociraptor", "BASE_URL"),
  });
}

// Light-task model (#2593): an OPTIONAL cheaper model for small, well-scoped calls — language hunts
// (CQL/KQL/ES|QL/SPL) and query translation, and the middle step for VQL hunts (velo → light →
// synthesis). Returns undefined UNLESS DFIR_AI_LIGHT_MODEL is set; blank means those calls stay on
// the synthesis model. Provider/key/base URL fall back to the main AI config like second opinion.
export function buildLightProvider(): AnalyzeProvider | undefined {
  const model = process.env.DFIR_AI_LIGHT_MODEL?.trim();
  if (!model) return undefined;
  return buildProviderFrom({
    provider: AI_ROLE_SOURCES.light.provider(process.env),
    model,
    apiKey: resolveAiRoleSetting(process.env, "light", "KEY"),
    baseUrl: resolveAiRoleSetting(process.env, "light", "BASE_URL"),
  });
}

export interface RuntimePipelineParams {
  provider?: AnalyzeProvider;
  synthesisProvider?: AnalyzeProvider;
  // Dedicated model for Velociraptor VQL hunt generation (#70); falls back to synthesis/main.
  velociraptorProvider?: AnalyzeProvider;
  // Optional light-task model for small calls (#2593); undefined → those calls use synthesis.
  lightProvider?: AnalyzeProvider;
  stateStore: StateStoreImpl;
  store: CaseStore;
  // The batched Velociraptor driver's stores (#1439); undefined in scripts and most tests.
  bulkImportSink?: BulkImportSink;
  imageLoader?: ConstructorParameters<typeof AnalysisPipelineImpl>[0]["imageLoader"];
  onState?: (state: InvestigationState) => void;
  incrementalMerge?: boolean; // #1874
  onStateChanged?: (caseId: string) => void;
  // Fired after a real synthesis run with the findings diff + new state (issue #58 notifications).
  onSynth?: ConstructorParameters<typeof AnalysisPipelineImpl>[0]["onSynth"];
  // Provided only when the AI vision provider is external (not local). See ocrRedact.ts.
  ocrRunner?: ConstructorParameters<typeof AnalysisPipelineImpl>[0]["ocrRunner"];
  // Optional Presidio layer (Task 7). Absent → the option stays undefined and the gate is a no-op
  // for every one of the 27 AI call sites that funnel through analyzeRestored.
  presidio?: ConstructorParameters<typeof AnalysisPipelineImpl>[0]["presidio"];
  presidioPendingStore?: ConstructorParameters<typeof AnalysisPipelineImpl>[0]["presidioPendingStore"];
  aiAuthoredStore?: ConstructorParameters<typeof AnalysisPipelineImpl>[0]["aiAuthoredStore"];
  // Shared logger so AI/OCR/anonymization debug traces land in the same session + per-case logs.
  logger?: Logger;
  // CISA KEV catalog (issue #99): passed to the pipeline so synthesis context includes KEV hits.
  kevStore?: KevStore;
  // Clock-skew store (#228): synthesis measures per-host offsets from the PRE-merge timeline (the
  // correlation that follows collapses the anchors) and stores them here.
  clockSkewStore?: ClockSkewStore;
  // Incident-type store (#236): synthesis reads the case's chosen type for its one-line hint.
  // Passed in rather than built here — it needs the custom-types dir, not just the case store.
  incidentTypeStore?: IncidentTypeStore;
  // Second LLM opinion (issue #116): a different model + its persistence store, plus the model
  // labels for the comparison header. Absent → the feature is disabled (route 501).
  secondOpinionProvider?: AnalyzeProvider;
  secondOpinionStore?: SecondOpinionStore;
  synthesisModelLabel?: string;
  // #1734: the fallback synthesis model and its label; absent → a safety stop fails once.
  synthesisFallback?: { provider: AnalyzeProvider; label: string };
  synthesisSafetyRetries?: number; // #1740: DFIR_AI_SYNTH_SAFETY_RETRIES, read at startup
  secondOpinionModelLabel?: string;
  referee?: { provider: AnalyzeProvider; label: string };
  stateLock?: StateLock;
  analysisRunStore?: AnalysisRunStore;
  operationalMetrics?: OperationalMetricsStore;
  // #2083: DFIR_AI_CAPTURE_SAFETY_STOPS — absent (the default) → a refused prompt is never saved.
  safetyStopCapture?: SafetyStopCapture;
  // Global, file-backed fleet roster — threaded rather than built inline because it is not a
  // per-case CaseStore store. Feeds host alias resolution + the pre-synthesis merge gate.
  velociraptorClientStore?: ConstructorParameters<typeof AnalysisPipelineImpl>[0]["velociraptorClientStore"];
  hostDuplicateDismissalStore?: ConstructorParameters<
    typeof AnalysisPipelineImpl
  >[0]["hostDuplicateDismissalStore"];
  evidenceAttestationStore?: ConstructorParameters<
    typeof AnalysisPipelineImpl
  >[0]["evidenceAttestationStore"];
  // #3114: extra host / user names every AI call masks (the CLI's pre-reset state); unset on the server.
  extraRawNames?: MaskNames;
}

type MaskNames = { readonly hosts: readonly string[]; readonly usernames: readonly string[] };

// Names masked on top of the case's own (#3114: `reanalyze --reset` keeps masking what the pre-reset
// state knew). No extra names → the source is returned as is.
function withExtraNames(
  inner: { load(caseId: string): Promise<MaskNames> },
  extra: MaskNames | undefined,
): { load(caseId: string): Promise<MaskNames> } {
  if (!extra || (extra.hosts.length === 0 && extra.usernames.length === 0)) return inner;
  return {
    async load(caseId) {
      const base = await inner.load(caseId);
      return {
        hosts: [...new Set([...base.hosts, ...extra.hosts])],
        usernames: [...new Set([...base.usernames, ...extra.usernames])],
      };
    },
  };
}

export function buildRuntimePipeline(params: RuntimePipelineParams): AnalysisPipelineImpl {
  return new AnalysisPipelineImpl({
    provider: params.provider,
    synthesisProvider: params.synthesisProvider,
    velociraptorProvider: params.velociraptorProvider,
    lightProvider: params.lightProvider,
    secondOpinionProvider: params.secondOpinionProvider,
    secondOpinionStore: params.secondOpinionStore,
    synthesisModelLabel: params.synthesisModelLabel,
    synthesisFallback: params.synthesisFallback,
    synthesisSafetyRetries: params.synthesisSafetyRetries,
    secondOpinionModelLabel: params.secondOpinionModelLabel,
    referee: params.referee,
    stateLock: params.stateLock,
    stateStore: params.stateStore,
    bulkImportSink: params.bulkImportSink,
    sigmaGrader: sigmaGrader(), // #2202/#2204 import-time Sigma rules (installed or bundled release)
    falsePositiveStore: new FalsePositiveStore(params.store),
    scopeStore: new ScopeStore(params.store),
    assetOverridesStore: new AssetOverridesStore(params.store),
    velociraptorClientStore: params.velociraptorClientStore,
    hostDuplicateDismissalStore:
      params.hostDuplicateDismissalStore ?? new HostDuplicateDismissalStore(params.store),
    evidenceAttestationStore: params.evidenceAttestationStore ?? new EvidenceAttestationStore(params.store),
    imageLoader: params.imageLoader ?? makeImageLoader(params.store),
    onState: params.onState,
    incrementalMerge: params.incrementalMerge,
    onStateChanged: params.onStateChanged,
    onSynth: params.onSynth,
    anonStore: new AnonControlStore(params.store),
    customEntitiesStore: new CustomEntitiesStore(params.store),
    discoveredStore: new DiscoveredEntitiesStore(params.store),
    anonMapStore: new AnonMapStore(params.store), // #2657
    // H3: Watson's roster, plus the linked client profile's name and domains in a hunt case (#2670).
    rawNamesStore: withExtraNames(
      new HuntProfileNames(
        new WatsonRosterNames(new WatsonChatStore(params.store)),
        new HuntClientLinkStore(params.store),
        new ClientProfileStore(join(dirname(params.store.casesRoot), "client-profiles")),
      ),
      params.extraRawNames,
    ),
    synthMetaStore: new SynthMetaStore(params.store),
    findingSeverityRestoreStore: new FindingSeverityRestoreStore(params.store), // #1973
    veloHuntStore: new VeloHuntStore(params.store), // #1588 collection inventory
    huntInventoryStore: new HuntInventoryStore(params.store), // #2670 approved items for the hunt framing
    analysisRunStore: params.analysisRunStore,
    operationalMetrics: params.operationalMetrics,
    aiCostStore: new AiCostStore(params.store),
    safetyStopCapture: params.safetyStopCapture,
    correlationProfileStore: new CorrelationProfileStore(params.store),
    mainSourceStore: new CaseMainSourceStore(params.store), // #2559
    iocAttributionStore: new IocAttributionStore(params.store), // #2561 trusted-source rows for synthesis
    notebookStore: new NotebookStore(params.store),
    hypothesisStore: new HypothesisStore(params.store), // #140 auto-generate hypotheses on synthesis
    findingTaskStore: new FindingTaskStore(params.store), // #1418 per-finding analyst tasks after synthesis
    learnedPatternStore: new LearnedPatternStore(params.store), // #65 feed learned dismissal patterns into synthesis
    sourceTrustStore: new SourceTrustStore(params.store), // #66 per-source trust weights for merge + confidence
    clockSkewStore: params.clockSkewStore, // #228 measure clock skew on the PRE-merge timeline
    incidentTypeStore: params.incidentTypeStore, // #236 frame synthesis with the case's incident type
    playbookStore: new PlaybookStore(params.store), // #2 feed DONE/SKIPPED task status into synthesis
    importMetaStore: new ImportMetaStore(params.store), // #10 flag a zero-yield AI import as a coverage gap
    cloudCoverageStore: new CloudCoverageStore(params.store), // #1063 per-upload cloud coverage for synthesis + the panel
    aiControlStore: new AiControlStore(params.store),
    huntOutcomeStore: new HuntOutcomeStore(params.store), // #157 hunting feedback loop
    // #1411 Watson reads the analyst's marks, host-scope decisions and dwell windows. Read-only
    // instances: TagsStore gets no protection sink because nothing here writes a tag.
    tagsStore: new TagsStore(params.store),
    commentsStore: new CommentsStore(params.store),
    hostScopeStore: new HostScopeStore(params.store),
    dwellWindowStore: new DwellWindowStore(params.store),
    superTimelineStore: new SuperTimelineStore(
      params.store,
      Number(process.env.DFIR_SUPERTIMELINE_MAX) || undefined,
      params.operationalMetrics,
    ), // explainEvent falls back here for raw super-only events
    authObservationStore: new AuthObservationStore(
      params.store,
      Number(process.env.DFIR_SPRAY_OBSERVATION_RETENTION_HOURS) || undefined,
      params.operationalMetrics,
    ), // #1104 cross-upload password-spray detection
    cloudStateStore: new CloudStateStore(params.store), // #2305 configuration-snapshot observations
    cloudRecordStore: new CloudRecordStore(params.store), // #2301 cloud-record dedup + provenance
    ocrRunner: params.ocrRunner,
    presidio: params.presidio,
    presidioPendingStore: params.presidioPendingStore ?? new PresidioPendingStore(params.store),
    aiAuthoredStore: params.aiAuthoredStore ?? new AiAuthoredTextStore(params.store),
    logger: params.logger,
    kevStore: params.kevStore,
    iocAliasStore: new IocAliasStore(params.store), // #82: keep analyst IOC merges applied across re-synthesis
  });
}
