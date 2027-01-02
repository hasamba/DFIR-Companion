import { ProviderError, type AIProvider, type AnalyzeImage } from "../providers/provider.js";
import { createConsoleLogger, normalizeLogLevel, type Logger } from "../logging/logger.js";
import { CaseKeyedMap } from "../storage/caseKeyedState.js";
import type { CaptureMetadata } from "../types.js";
import type { InvestigationState } from "./stateTypes.js";
import type { CaseStateReader } from "./hostScopeLoad.js";
import { type ExecSummary, type ExplainEventResult, type RemediationPlan } from "./responseSchema.js";
import type { mergeDelta, WindowContext } from "./stateMerge.js";
import { mergeDeltaYielding } from "./mergeYielding.js";
import { announceCaseMerge, mergeIntoCase, type CaseMergeResult } from "./caseMerge.js";
import { currentMergeSession, serializeInMergeHold } from "./mergeSession.js";
import type { MergeCommitHooks } from "./mergeCommitCheck.js";
import { checkConfiguredPromptDrift } from "./promptCapabilities.js";
import { type SuggestOutcome } from "./taggerRuleSuggest.js";
import { type GapHypothesesResult } from "./gapHypothesis.js";
import { type KnownUnknownItem } from "./knownUnknowns.js";
import * as ingest from "./ingest/index.js";
import { describeCloudStreamDisclosure, type CloudStreamDisclosure } from "./cloudStreamDisclosure.js";
// The options bag and the retry policy moved out with the families that read them (#418).
import type { PipelineOptions } from "./ai/pipelineOptions.js";
import { buildAiCallOpts } from "./ai/aiCallOpts.js";
export type { PipelineOptions } from "./ai/pipelineOptions.js";
import { withRetry } from "./ai/retry.js";
import { logAiCallFailure } from "./ai/aiCallFailureLog.js";
import { buildImportOpts, type ImportContext } from "./ingest/importContext.js";

import type { AiArgs, AiExtractionArgs, ImporterArgs } from "./ai/delegationArgs.js";
// The prompt registry moved to ai/prompts/ (#384). Imported for the pipeline's own use and re-exported below, because 23 modules and the eval harness import these names from here.
export * from "./ai/prompts/index.js";
// The AI-backed families extracted in #418. Each method below is a one-line delegation; the result types moved with them and are re-exported here, because routes/reports/tests import them from this module and the extraction is not supposed to be visible to callers.
import type { CaseReportContext } from "./ai/caseReports.js";
import * as caseReports from "./ai/caseReports.js";
import type { AnalystQueryContext } from "./ai/analystQueries.js";
import * as analystQueries from "./ai/analystQueries.js";
import type { SessionSummaryResult, StarredSummaryResult, ViewReportContext } from "./ai/viewReports.js";
import * as viewReports from "./ai/viewReports.js";
export {
  VIEW_SUMMARY_MAX_ROWS,
  type StarredSummaryResult,
  type SessionSummaryResult,
} from "./ai/viewReports.js";
import type { ExtractionContext } from "./ai/extraction.js";
import * as extraction from "./ai/extraction.js";
import { presidioGateAll, type MaskedText } from "./ai/providerCall.js";
import { gateBindings } from "./ai/gateBindings.js";
import { presidioPreviewText } from "./ai/aiPreviewCall.js";
import { runPreflight } from "./ai/runPreflight.js";
import type { KnownEntities } from "./anonymize.js";
import type { AnonControl } from "./anonControl.js";
import type { HuntContext } from "./ai/hunts.js";
import { bindCaseHunts, type CaseHuntContext, type CaseHuntsApi } from "./ai/caseHunts.js";
import * as synthesis from "./ai/synthesis.js";
import type { SynthesisContext } from "./ai/synthesis.js";
import * as deepPassRun from "./ai/deepPassRun.js";
import * as secondLookRun from "./ai/secondLookRun.js";
import type { SecondLookPreview, SecondLookRunResult } from "./ai/secondLookRun.js";
import type { SecondOpinionContext } from "./ai/secondOpinionRun.js";
import * as secondOpinionRun from "./ai/secondOpinionRun.js";
import type { DeepPassPreview, DeepPassResult } from "./ai/deepPassRun.js";
export type { DeepPassResult } from "./ai/deepPassRun.js";
import * as hunts from "./ai/hunts.js";
import * as nextSteps from "./ai/nextSteps.js";
import * as promptBlocks from "./ai/promptBlocks.js";
import { safeAiErrorKind, safeAiPhase } from "./operationalMetrics.js";
import { type SecondOpinion } from "./secondOpinion.js";
import { type AggregateStats } from "./logAggregate.js";
import { persistCloudCoverage, type CloudCoverageSummary } from "./cloudCoverage.js";
import { persistCloudImportFolds } from "./cloudCoverageFold.js";
import { persistWeaknesses } from "./cloudWeaknessStore.js";
import { type KevCatalog } from "./kev.js";
import { type HuntSuggestion } from "./huntSuggest.js";
import { type PlaybookHuntSuggestion } from "./playbookHunt.js";
import type { SuperQuery, SuperLabelMap } from "./superTimeline.js";
import { type MemoryNextStep } from "./memoryNextStep.js";
import { type QueryTranslationResult } from "./queryTranslate.js";
import { type HuntPlatform } from "./huntPlatforms.js";
import type { PlaybookTask } from "./playbook.js";
import { analysisProviderModels, findAnalysisProvider } from "./ai/providerRoster.js";
import {
  previewPipelineWatsonRound,
  runPipelineWatsonRound,
  type WatsonPreviewArgs,
  type WatsonRoundArgs,
} from "./ai/watson/pipelineRound.js";
import { type HypothesisReviewItem } from "./hypothesis.js";
import { withDistinctBareHosts } from "./hostDuplicateDismissals.js";
import { mergeModelDelta } from "./attackerRaiseMerge.js";

export class AnalysisPipeline {
  private readonly log: Logger;
  // Lazily loaded from opts.kevStore so we don't block the constructor on disk I/O.
  private kevCatalogCache: KevCatalog | undefined;

  /** The ONLY thing src/analysis/ingest/ ever receives (#384). Passing `this` would have made `opts` and four methods public just for importers; this adapter closes over the permitted operations instead, so class members stay private. `opts` is exposed through getters, not a snapshot — a copy at construction would go stale the first settings save. Down to three operations since #418 moved `noteEmptyImport`/`persistPlasoParsed` into `ingest/importState.ts`. */
  private readonly importCtx: ImportContext;

  /** The same adapter idea for the AI-backed families extracted in #418 — narrower views per family, live getters rather than a snapshot for the reason importCtx gives above. */
  private readonly aiCtx: CaseReportContext &
    AnalystQueryContext &
    ViewReportContext &
    HuntContext &
    CaseHuntContext &
    promptBlocks.PromptBlockContext &
    ExtractionContext &
    SynthesisContext &
    SecondOpinionContext;

  constructor(private readonly opts: PipelineOptions) {
    this.log = opts.logger ?? createConsoleLogger(normalizeLogLevel(process.env.DFIR_LOG_LEVEL));
    this.importCtx = {
      opts: buildImportOpts(opts),
      withStateLock: (caseId, fn) => this.withStateLock(caseId, fn),
      mergeWithAliases: (state, delta, ctx) => this.mergeWithAliases(state, delta, ctx),
      ...(opts.incrementalMerge
        ? { mergeIntoCase: (caseId, delta, ctx, hooks) => this.mergeIntoCase(caseId, delta, ctx, hooks) }
        : {}),
    };
    this.aiCtx = {
      opts: buildAiCallOpts(opts),
      log: this.log,
      requireProvider: (purpose) => this.requireProvider(purpose),
      withStateLock: (caseId, fn) => this.withStateLock(caseId, fn),
      mergeWithAliases: (state, delta, c) =>
        mergeModelDelta(opts.iocAttributionStore, state, delta, (d) => this.mergeWithAliases(state, d, c)), // #4029
      warnOnPromptDrift: () => this.warnOnPromptDrift(),
      lastSynthHash: this.lastSynthHash,
      recordImportTruncation: (caseId, stats, file) => {
        this.importTruncationFile.set(caseId, file);
        if (stats) this.importTruncation.set(caseId, stats);
        else this.importTruncation.delete(caseId);
      },
      getKevCatalog: () => this.getKevCatalog(),
      withRetry: (caseId, label, fn, retries, backoffMs) =>
        this.withRetry(caseId, label, fn, retries, backoffMs),
      recordRetry: (caseId, label, err) => this.recordRetry(label, err),
      ...gateBindings(() => this.aiCtx),
      promoteSuperTimeline: (caseId, events, o) => this.promoteSuperTimeline(caseId, events, o),
    };
  }

  // Wraps mergeDelta with the case's analyst IOC-merge aliases (#82), if any store is configured — every import/synthesis call site uses this instead of calling mergeDelta directly, so a merged duplicate value stays folded onto its canonical IOC across every future window/re-synthesis.
  private async mergeWithAliases(
    state: InvestigationState,
    delta: Parameters<typeof mergeDelta>[1],
    ctx: WindowContext,
  ): Promise<InvestigationState> {
    const refused = await withDistinctBareHosts(this.opts.hostDuplicateDismissalStore, state.caseId, ctx);
    if (!this.opts.iocAliasStore) return mergeDeltaYielding(state, delta, refused); // #3248: + dismissals
    const { aliases } = await this.opts.iocAliasStore.load(state.caseId);
    return mergeDeltaYielding(state, delta, { ...refused, iocAliases: aliases });
  }

  // An importer's merge + save + announce (#1874, analysis/caseMerge.ts), with the same IOC aliases as mergeWithAliases. `hooks`: the caller's commit point is the save, not the announce (#3583).
  private async mergeIntoCase(
    caseId: string,
    delta: Parameters<typeof mergeDelta>[1],
    ctx: WindowContext,
    hooks?: MergeCommitHooks,
  ): Promise<CaseMergeResult> {
    const aliases = (await this.opts.iocAliasStore?.load(caseId))?.aliases;
    const withRefusals = await withDistinctBareHosts(this.opts.hostDuplicateDismissalStore, caseId, ctx);
    const withAliases = aliases ? { ...withRefusals, iocAliases: aliases } : withRefusals;
    const merge = (state: InvestigationState) => mergeDeltaYielding(state, delta, withAliases);
    const session = currentMergeSession(caseId); // a drop batch's merge hold (#3676)
    const out = await mergeIntoCase(this.opts.stateStore, caseId, delta, withAliases, merge, hooks, session);
    if (!out.deferred) await announceCaseMerge(this.opts, caseId, out); // a held one: at its flush
    return out;
  }

  // Serializes the load->merge->save critical section of every import/analyze method per caseId, so two concurrent imports for the same case can't race (second save clobbering the first's merged delta). See src/analysis/stateLock.ts. Falls back to running fn immediately when no lock is configured (e.g. some script/test call sites). CAUTION: never call this from inside another withStateLock/runExclusive callback for the SAME caseId — that nests onto the outer call's own unresolved promise and deadlocks. Inside a drop batch's merge hold (#3676) the hold owns the lock: its importers serialize on the hold's own mutex.
  private withStateLock<T>(caseId: string, fn: () => Promise<T>): Promise<T> {
    return serializeInMergeHold(caseId, fn) ?? this.opts.stateLock?.runExclusive(caseId, fn) ?? fn();
  }

  // Wraps the module-level withRetry() with server-log visibility: every AI call site in this class routes through here, not withRetry() directly — a failed/retried AI call also logs a WARN per attempt with the case id, call label, provider error kind, and retry/give-up state.
  private withRetry<T>(
    caseId: string,
    label: string,
    fn: () => Promise<T>,
    retries: number,
    backoffMs: number,
  ): Promise<T> {
    return withRetry(fn, retries, backoffMs, (err, attempt, willRetry) => {
      const failed = logAiCallFailure(this.log, caseId, label, err, attempt, willRetry);
      if (failed && willRetry) this.recordRetry(label, err);
    });
  }

  // The ai_retry metric, shared by withRetry and a caller's own retry (#1740 safety retries).
  private recordRetry(label: string, err: unknown): void {
    void this.opts.operationalMetrics?.record({
      type: "ai_retry",
      phase: safeAiPhase(label),
      errorKind: safeAiErrorKind(err instanceof ProviderError ? err.kind : "other"),
    });
  }

  private async getKevCatalog(): Promise<KevCatalog | undefined> {
    if (!this.opts.kevStore) return undefined;
    if (!this.kevCatalogCache) this.kevCatalogCache = await this.opts.kevStore.loadCatalog();
    return this.kevCatalogCache;
  }

  // Called by the /kev routes after a catalog update so the next synthesis picks it up.
  invalidateKevCache(): void {
    this.kevCatalogCache = undefined;
  }

  hasAiProvider(): boolean {
    return Boolean(this.opts.provider);
  }

  /** The Presidio gate over text a route masked itself (#1952); several texts → one hold (#2980). */
  presidioGateMasked(caseId: string, text: MaskedText, known: KnownEntities, control: AnonControl | null) {
    // "jev": an on-demand review, not a synthesis — clearing its hold leaves the conclusions alone.
    return presidioGateAll(this.aiCtx, caseId, "jev", text, known, control);
  }

  /** What that gate would do, with nothing saved or held — the AI preview's Jev answer (#2515). */
  presidioPreviewMasked(...args: AiArgs<typeof presidioPreviewText>) {
    return presidioPreviewText(this.aiCtx, ...args);
  }

  /** #4168, #4189: can the run finish? For a route with work of its own (a backup) before synthesize(). */
  readonly runPreflight = (...a: AiArgs<typeof runPreflight>) => runPreflight(this.aiCtx, ...a);

  // Text features resolve `synthesisProvider ?? provider`, so this preserves OCR-less installs. Do not gate them on hasAiProvider(), which reflects only screenshot/vision capability.
  hasSynthesisProvider(): boolean {
    return Boolean(this.opts.synthesisProvider ?? this.opts.provider);
  }

  analysisProviderModels(): Array<{ provider: string; model: string }> {
    return analysisProviderModels(this.opts);
  }

  analysisTextProviderModel(): { provider: string; model: string } | null {
    const provider = this.opts.synthesisProvider ?? this.opts.provider;
    return provider ? { provider: provider.name, model: provider.model } : null;
  }
  analysisProvider(providerName: string, model: string): AIProvider | undefined {
    return findAnalysisProvider(this.opts, providerName, model);
  }

  private requireProvider(purpose: string): AIProvider {
    if (!this.opts.provider)
      throw new Error(`AI provider not configured; ${purpose} requires an AI provider`);
    return this.opts.provider;
  }

  /** Scan already-masked text with Presidio; fail closed on a scan error or unapproved value. */

  /** Scan one complete masked import up front so batched CSV/log analysis needs one approval round. */

  // Hash of the last successfully-synthesized inputs per case, to skip the (expensive) AI call when nothing changed since the last run. In-memory: a fresh process (or `force`) always synthesizes.
  private readonly lastSynthHash = new CaseKeyedMap<string>(() => this.opts.stateStore?.casesRoot); // #1866
  // Per-case log-aggregation truncation (investigation-guidance #10, trigger b): set by analyzeLog when the distinct-template cap dropped patterns the AI never saw; consumed once to stamp a cap-hit warning onto import-meta — a side channel since import methods return only the state.
  private readonly importTruncation = new CaseKeyedMap<{ file: string; stats: AggregateStats }>(
    () => this.opts.stateStore?.casesRoot,
  );
  private readonly importTruncationFile = new CaseKeyedMap<string>(() => this.opts.stateStore?.casesRoot);
  /** The pattern cap the named file's log triage hit. Another file's note is dropped, never lent. */
  consumeImportTruncation(caseId: string, file?: string): AggregateStats | undefined {
    const stats = this.importTruncation.get(caseId);
    const owner = this.importTruncationFile.get(caseId);
    this.importTruncation.delete(caseId);
    return file === undefined || owner === undefined || owner === file ? stats : undefined;
  }
  // Warn ONCE per process when a synthesis-prompt override is missing shipped capabilities (investigation-guidance #1) — preflight surfaces the same drift in the UI.
  private warnedPromptDrift = false;

  private warnOnPromptDrift(): void {
    if (this.warnedPromptDrift) return;
    this.warnedPromptDrift = true;
    for (const d of checkConfiguredPromptDrift()) {
      this.log.warn(
        `[DFIR] prompt override ${d.file} is missing capabilities: ${d.missing.join(", ")} — ` +
          `model output will silently lack them; re-run 'npm run prompts:eject' to refresh it`,
      );
    }
  }

  /** `loadImage`: the AI preview's chosen image (#2515); the case's own loader otherwise. */
  analyzeWindow(
    caseId: string,
    captures: CaptureMetadata[],
    loadImage?: (caseId: string, file: string) => Promise<AnalyzeImage>,
  ): Promise<InvestigationState> {
    return extraction.analyzeWindow(this.aiCtx, caseId, captures, loadImage);
  }

  analyzeCsv(...args: AiExtractionArgs<typeof extraction.analyzeCsv>): Promise<InvestigationState> {
    return extraction.analyzeCsv(this.aiCtx, ...args);
  }

  analyzeLog(...args: AiExtractionArgs<typeof extraction.analyzeLog>): Promise<InvestigationState> {
    return extraction.analyzeLog(this.aiCtx, ...args);
  }

  importThor(...args: ImporterArgs<typeof ingest.importThor>): Promise<InvestigationState> {
    return ingest.importThor(this.importCtx, ...args);
  }
  importSiem(...args: ImporterArgs<typeof ingest.importSiem>): Promise<InvestigationState> {
    return ingest.importSiem(this.importCtx, ...args);
  }
  importEvtxXml(...args: ImporterArgs<typeof ingest.importEvtxXml>): Promise<InvestigationState> {
    return ingest.importEvtxXml(this.importCtx, ...args);
  }
  importBashHistory(...args: ImporterArgs<typeof ingest.importBashHistory>): Promise<InvestigationState> {
    return ingest.importBashHistory(this.importCtx, ...args);
  }
  importDeclarative(...args: ImporterArgs<typeof ingest.importDeclarative>): Promise<InvestigationState> {
    return ingest.importDeclarative(this.importCtx, ...args);
  }
  promoteSuperTimeline(
    ...args: ImporterArgs<typeof ingest.promoteSuperTimeline>
  ): Promise<InvestigationState> {
    return ingest.promoteSuperTimeline(this.importCtx, ...args);
  }

  /** #2206: re-graded rows through the same-id merge; the rule snapshot imports grade with. */
  mergeSigmaRegrade(...args: ImporterArgs<typeof ingest.mergeSigmaRegrade>) {
    return ingest.mergeSigmaRegrade(this.importCtx, ...args);
  }
  sigmaSnapshot() {
    return this.importCtx.opts.sigmaGrader?.snapshot();
  }

  promoteSuperTimelineWithOutcome(...args: ImporterArgs<typeof ingest.promoteSuperTimelineWithOutcome>) {
    return ingest.promoteSuperTimelineWithOutcome(this.importCtx, ...args);
  }

  importChainsaw(...args: ImporterArgs<typeof ingest.importChainsaw>): Promise<InvestigationState> {
    return ingest.importChainsaw(this.importCtx, ...args);
  }
  importHayabusa(...args: ImporterArgs<typeof ingest.importHayabusa>): Promise<InvestigationState> {
    return ingest.importHayabusa(this.importCtx, ...args);
  }
  importVelociraptor(...args: ImporterArgs<typeof ingest.importVelociraptor>): Promise<InvestigationState> {
    return ingest.importVelociraptor(this.importCtx, ...args);
  }
  importVelociraptorFile(
    ...args: ImporterArgs<typeof ingest.importVelociraptorFile>
  ): Promise<InvestigationState> {
    return ingest.importVelociraptorFile(this.importCtx, ...args);
  }
  importWindowsLogFile(
    ...args: ImporterArgs<typeof ingest.importWindowsLogFile>
  ): Promise<InvestigationState> {
    return ingest.importWindowsLogFile(this.importCtx, ...args); // SIEM JSON Lines / EVTX XML from disk (#2823)
  }
  // A pulled Velociraptor artifact: a Hayabusa result takes the Hayabusa importer, as from the drop folder (#1756).
  importVelociraptorArtifact(
    ...args: ImporterArgs<typeof ingest.importVelociraptorArtifact>
  ): Promise<InvestigationState> {
    return ingest.importVelociraptorArtifact(this.importCtx, ...args);
  }
  importEcar(...args: ImporterArgs<typeof ingest.importEcar>): Promise<InvestigationState> {
    return ingest.importEcar(this.importCtx, ...args);
  }

  importCrowdstrike(...args: ImporterArgs<typeof ingest.importCrowdstrike>): Promise<InvestigationState> {
    return ingest.importCrowdstrike(this.importCtx, ...args);
  }

  importCombinedLog(...args: ImporterArgs<typeof ingest.importCombinedLog>): Promise<InvestigationState> {
    return ingest.importCombinedLog(this.importCtx, ...args);
  }

  importCiscoAsa(...args: ImporterArgs<typeof ingest.importCiscoAsa>): Promise<InvestigationState> {
    return ingest.importCiscoAsa(this.importCtx, ...args);
  }
  importFirewall(...args: ImporterArgs<typeof ingest.importFirewall>): Promise<InvestigationState> {
    return ingest.importFirewall(this.importCtx, ...args); // FortiGate / PAN-OS (#3237)
  }
  importSnort(...args: ImporterArgs<typeof ingest.importSnort>): Promise<InvestigationState> {
    return ingest.importSnort(this.importCtx, ...args);
  }
  importYara(...args: ImporterArgs<typeof ingest.importYara>): Promise<InvestigationState> {
    return ingest.importYara(this.importCtx, ...args);
  }
  importSyslog(...args: ImporterArgs<typeof ingest.importSyslog>): Promise<InvestigationState> {
    return ingest.importSyslog(this.importCtx, ...args);
  }

  importNetwork(...args: ImporterArgs<typeof ingest.importNetwork>): Promise<InvestigationState> {
    return ingest.importNetwork(this.importCtx, ...args);
  }

  importSocrates(...args: ImporterArgs<typeof ingest.importSocrates>): Promise<InvestigationState> {
    return ingest.importSocrates(this.importCtx, ...args);
  }

  importSecurityOnion(...args: ImporterArgs<typeof ingest.importSecurityOnion>): Promise<InvestigationState> {
    return ingest.importSecurityOnion(this.importCtx, ...args);
  }

  importKape(...args: ImporterArgs<typeof ingest.importKape>): Promise<InvestigationState> {
    return ingest.importKape(this.importCtx, ...args);
  }

  importWer(...args: ImporterArgs<typeof ingest.importWer>): Promise<InvestigationState> {
    return ingest.importWer(this.importCtx, ...args);
  }

  importLinuxPersist(...args: ImporterArgs<typeof ingest.importLinuxPersist>): Promise<InvestigationState> {
    return ingest.importLinuxPersist(this.importCtx, ...args);
  }

  importMacosPersist(...args: ImporterArgs<typeof ingest.importMacosPersist>): Promise<InvestigationState> {
    return ingest.importMacosPersist(this.importCtx, ...args);
  }

  importRclone(...args: ImporterArgs<typeof ingest.importRclone>): Promise<InvestigationState> {
    return ingest.importRclone(this.importCtx, ...args);
  }

  importCybertriage(...args: ImporterArgs<typeof ingest.importCybertriage>): Promise<InvestigationState> {
    return ingest.importCybertriage(this.importCtx, ...args);
  }

  async importM365(...args: ImporterArgs<typeof ingest.importM365>): Promise<InvestigationState> {
    const { state, coverage } = await ingest.importM365(this.importCtx, ...args);
    await persistCloudCoverage(this.opts.cloudCoverageStore, args[0], coverage);
    return state;
  }

  importCloudSnapshot(...args: ImporterArgs<typeof ingest.importCloudSnapshot>): Promise<InvestigationState> {
    return ingest.importCloudSnapshot(this.importCtx, ...args);
  }

  importOkta(...args: ImporterArgs<typeof ingest.importOkta>): Promise<InvestigationState> {
    return ingest.importOkta(this.importCtx, ...args);
  }
  importMdeHunting(...args: ImporterArgs<typeof ingest.importMdeHunting>): Promise<InvestigationState> {
    return ingest.importMdeHunting(this.importCtx, ...args);
  }

  importAzureStorageLog(
    ...args: ImporterArgs<typeof ingest.importAzureStorageLog>
  ): Promise<InvestigationState> {
    return ingest.importAzureStorageLog(this.importCtx, ...args);
  }
  importAwsFlowLog(...args: ImporterArgs<typeof ingest.importAwsFlowLog>): Promise<InvestigationState> {
    return ingest.importAwsFlowLog(this.importCtx, ...args);
  }
  importAzureFlowLog(...args: ImporterArgs<typeof ingest.importAzureFlowLog>): Promise<InvestigationState> {
    return ingest.importAzureFlowLog(this.importCtx, ...args);
  }
  importAzureTraffic(...args: ImporterArgs<typeof ingest.importAzureTraffic>): Promise<InvestigationState> {
    return ingest.importAzureTraffic(this.importCtx, ...args); // #3693
  }
  importGcpFlowLog(...args: ImporterArgs<typeof ingest.importGcpFlowLog>): Promise<InvestigationState> {
    const mixed = ingest.holdsOtherGcpLogs(args[1]); // #4305
    return mixed ? this.importCloudActivity(...args) : ingest.importGcpFlowLog(this.importCtx, ...args);
  }
  importDiskImageLog(...args: ImporterArgs<typeof ingest.importDiskImageLog>): Promise<InvestigationState> {
    return ingest.importDiskImageLog(this.importCtx, ...args);
  }
  importBulkExtractorUrl(
    ...args: ImporterArgs<typeof ingest.importBulkExtractorUrl>
  ): Promise<InvestigationState> {
    return ingest.importBulkExtractorUrl(this.importCtx, ...args);
  }

  importBulkExtractorCarved(
    ...args: ImporterArgs<typeof ingest.importBulkExtractorCarved>
  ): Promise<InvestigationState> {
    return ingest.importBulkExtractorCarved(this.importCtx, ...args);
  }

  importFlossResult(...args: ImporterArgs<typeof ingest.importFlossResult>): Promise<InvestigationState> {
    return ingest.importFlossResult(this.importCtx, ...args);
  }

  importCapaResult(...args: ImporterArgs<typeof ingest.importCapaResult>): Promise<InvestigationState> {
    return ingest.importCapaResult(this.importCtx, ...args);
  }

  importOlevbaResult(...args: ImporterArgs<typeof ingest.importOlevbaResult>): Promise<InvestigationState> {
    return ingest.importOlevbaResult(this.importCtx, ...args);
  }

  importSqliteRowState(
    ...args: ImporterArgs<typeof ingest.importSqliteRowState>
  ): Promise<InvestigationState> {
    return ingest.importSqliteRowState(this.importCtx, ...args);
  }

  importMobsfPermissions(
    ...args: ImporterArgs<typeof ingest.importMobsfPermissions>
  ): Promise<InvestigationState> {
    return ingest.importMobsfPermissions(this.importCtx, ...args);
  }

  importExporterFlow(...args: ImporterArgs<typeof ingest.importExporterFlow>): Promise<InvestigationState> {
    return ingest.importExporterFlow(this.importCtx, ...args);
  }

  importMacFsEvent(...args: ImporterArgs<typeof ingest.importMacFsEvent>): Promise<InvestigationState> {
    return ingest.importMacFsEvent(this.importCtx, ...args);
  }

  importMacSpotlightUsage(
    ...args: ImporterArgs<typeof ingest.importMacSpotlightUsage>
  ): Promise<InvestigationState> {
    return ingest.importMacSpotlightUsage(this.importCtx, ...args);
  }

  importMacLoginItem(...args: ImporterArgs<typeof ingest.importMacLoginItem>): Promise<InvestigationState> {
    return ingest.importMacLoginItem(this.importCtx, ...args);
  }

  async importGoogleWorkspace(
    ...args: ImporterArgs<typeof ingest.importGoogleWorkspace>
  ): Promise<InvestigationState> {
    const { state, coverage } = await ingest.importGoogleWorkspace(this.importCtx, ...args);
    await persistCloudCoverage(this.opts.cloudCoverageStore, args[0], coverage);
    return state;
  }

  importHindsight(...args: ImporterArgs<typeof ingest.importHindsight>): Promise<InvestigationState> {
    return ingest.importHindsight(this.importCtx, ...args);
  }

  importMacos(...args: ImporterArgs<typeof ingest.importMacos>): Promise<InvestigationState> {
    return ingest.importMacos(this.importCtx, ...args);
  }

  importLeapp(...args: ImporterArgs<typeof ingest.importLeapp>): Promise<InvestigationState> {
    return ingest.importLeapp(this.importCtx, ...args);
  }

  async importAws(...args: ImporterArgs<typeof ingest.importAws>): Promise<InvestigationState> {
    const { state, coverage, weaknesses } = await ingest.importAws(this.importCtx, ...args);
    await persistCloudCoverage(this.opts.cloudCoverageStore, args[0], coverage);
    await persistWeaknesses(this.opts.cloudCoverageStore?.weaknesses(), args[0], weaknesses); // #2560
    return state;
  }

  async importCloudActivity(
    ...args: ImporterArgs<typeof ingest.importCloudActivity>
  ): Promise<InvestigationState> {
    const { state, coverage } = await ingest.importCloudActivity(this.importCtx, ...args);
    await persistCloudCoverage(this.opts.cloudCoverageStore, args[0], coverage);
    return state;
  }

  importGuardDuty(...args: ImporterArgs<typeof ingest.importGuardDuty>): Promise<InvestigationState> {
    return ingest.importGuardDuty(this.importCtx, ...args);
  }
  importAppGateway(...args: ImporterArgs<typeof ingest.importAppGateway>): Promise<InvestigationState> {
    return ingest.importAppGateway(this.importCtx, ...args);
  }
  importGraphActivity(...args: ImporterArgs<typeof ingest.importGraphActivity>): Promise<InvestigationState> {
    return ingest.importGraphActivity(this.importCtx, ...args);
  }
  importK8sAudit(...args: ImporterArgs<typeof ingest.importK8sAudit>): Promise<InvestigationState> {
    return ingest.importK8sAudit(this.importCtx, ...args);
  }
  importOsquery(...args: ImporterArgs<typeof ingest.importOsquery>): Promise<InvestigationState> {
    return ingest.importOsquery(this.importCtx, ...args);
  }
  importPlaso(...args: ImporterArgs<typeof ingest.importPlaso>): Promise<InvestigationState> {
    return ingest.importPlaso(this.importCtx, ...args);
  }

  importPlasoFile(...args: ImporterArgs<typeof ingest.importPlasoFile>): Promise<InvestigationState> {
    return ingest.importPlasoFile(this.importCtx, ...args);
  }

  // A large or gzip cloud export, streamed from disk (#2303); its coverage carries the disclosure.
  async importCloudFile(
    ...args: ImporterArgs<typeof ingest.importCloudFile>
  ): Promise<{ state: InvestigationState; disclosure: CloudStreamDisclosure }> {
    const { state, coverage, disclosure, weaknesses } = await ingest.importCloudFile(this.importCtx, ...args);
    const importDisclosure = describeCloudStreamDisclosure(disclosure).map((d) => d.slice(0, 400));
    const drafts = coverage.map((c) => ({ ...c, importDisclosure, streamDisclosure: disclosure }));
    // A collection page folds into its group (#2538), a drop batch takes them (#2540); weaknesses per case (#2560).
    await persistCloudImportFolds(this.opts.cloudCoverageStore, args[0], drafts, weaknesses, args[3]);
    return { state, disclosure };
  }

  // A drop-folder batch's one note for its empty files (#2540).
  commitImportNote(...args: ImporterArgs<typeof ingest.commitImportNote>): Promise<InvestigationState> {
    return ingest.commitImportNote(this.importCtx, ...args);
  }

  // A live collection's whole-export summaries, once over every page of the run (#2482).
  importCloudCollectionSummary(
    ...args: ImporterArgs<typeof ingest.importCloudCollectionSummary>
  ): Promise<ingest.CollectionSummaryResult> {
    return ingest.importCloudCollectionSummary(this.importCtx, ...args);
  }

  importSentinelLinux(...args: ImporterArgs<typeof ingest.importSentinelLinux>): Promise<InvestigationState> {
    return ingest.importSentinelLinux(this.importCtx, ...args);
  }
  importAuditd(...args: ImporterArgs<typeof ingest.importAuditd>): Promise<InvestigationState> {
    return ingest.importAuditd(this.importCtx, ...args);
  }
  importJournald(...args: ImporterArgs<typeof ingest.importJournald>): Promise<InvestigationState> {
    return ingest.importJournald(this.importCtx, ...args);
  }
  importSysdig(...args: ImporterArgs<typeof ingest.importSysdig>): Promise<InvestigationState> {
    return ingest.importSysdig(this.importCtx, ...args);
  }
  importNuclei = (...a: ImporterArgs<typeof ingest.importNuclei>) =>
    ingest.importNuclei(this.importCtx, ...a);
  importAzureDns = (...a: ImporterArgs<typeof ingest.importAzureDns>) =>
    ingest.importAzureDns(this.importCtx, ...a);
  importPsTranscript = (...a: ImporterArgs<typeof ingest.importPsTranscript>) =>
    ingest.importPsTranscript(this.importCtx, ...a);

  importWazuh(...args: ImporterArgs<typeof ingest.importWazuh>): Promise<InvestigationState> {
    return ingest.importWazuh(this.importCtx, ...args);
  }
  importSandbox(...args: ImporterArgs<typeof ingest.importSandbox>): Promise<InvestigationState> {
    return ingest.importSandbox(this.importCtx, ...args);
  }
  importMemory(...args: ImporterArgs<typeof ingest.importMemory>): Promise<InvestigationState> {
    return ingest.importMemory(this.importCtx, ...args);
  }

  importEmail(...args: ImporterArgs<typeof ingest.importEmail>): Promise<InvestigationState> {
    return ingest.importEmail(this.importCtx, ...args);
  }

  importTheHive(...args: ImporterArgs<typeof ingest.importTheHive>): Promise<InvestigationState> {
    return ingest.importTheHive(this.importCtx, ...args);
  }

  importIris(...args: ImporterArgs<typeof ingest.importIris>): Promise<InvestigationState> {
    return ingest.importIris(this.importCtx, ...args);
  }

  // Everything below is a one-line delegation into src/analysis/ai/ (#418) — each method's documentation lives with its implementation there, so there is only ever one copy to keep true.
  readonly watsonRound = (...a: WatsonRoundArgs) => runPipelineWatsonRound(this.aiCtx, this.opts, ...a);
  readonly watsonPreview = (...a: WatsonPreviewArgs) =>
    previewPipelineWatsonRound(this.aiCtx, this.opts, ...a);

  explainEvent(caseId: string, eventId: string): Promise<ExplainEventResult> {
    return analystQueries.explainEvent(this.aiCtx, caseId, eventId);
  }

  knownUnknownsForCase(
    caseId: string,
    signal?: AbortSignal,
    reader?: CaseStateReader,
  ): Promise<KnownUnknownItem[]> {
    return promptBlocks.knownUnknownsForCase(this.aiCtx, caseId, signal, reader);
  }

  cloudCoverageForCase(caseId: string): Promise<CloudCoverageSummary> {
    return promptBlocks.cloudCoverageForCase(this.aiCtx, caseId);
  }

  suggestHunts(caseId: string, opts?: { excludeVql?: string }): Promise<HuntSuggestion[]> {
    return hunts.suggestHunts(this.aiCtx, caseId, opts);
  }

  /** #2559: hunts in the case's main-source language — ai/caseHunts.ts. */
  get caseHunts(): CaseHuntsApi {
    return bindCaseHunts(this.aiCtx);
  }

  suggestTechniqueHunts(
    caseId: string,
    techniqueId: string,
    techniqueName?: string,
  ): Promise<HuntSuggestion[]> {
    return hunts.suggestTechniqueHunts(this.aiCtx, caseId, techniqueId, techniqueName);
  }

  suggestMemoryNextSteps(caseId: string): Promise<MemoryNextStep[]> {
    return nextSteps.suggestMemoryNextSteps(this.aiCtx, caseId);
  }

  translateQuery(
    caseId: string,
    request: string,
    platforms?: readonly HuntPlatform[],
  ): Promise<QueryTranslationResult> {
    return hunts.translateQuery(this.aiCtx, caseId, request, platforms);
  }

  suggestTaggerRule(caseId: string, description: string): Promise<SuggestOutcome> {
    return nextSteps.suggestTaggerRule(this.aiCtx, caseId, description);
  }

  hypothesizeGaps(caseId: string): Promise<GapHypothesesResult> {
    return nextSteps.hypothesizeGaps(this.aiCtx, caseId);
  }

  suggestPlaybookHunts(
    caseId: string,
    tasks: PlaybookTask[],
    availableArtifacts: string[] = [],
    opts?: { excludeVql?: string },
  ): Promise<PlaybookHuntSuggestion[]> {
    return hunts.suggestPlaybookHunts(this.aiCtx, caseId, tasks, availableArtifacts, opts);
  }

  generateNarrative(...args: AiArgs<typeof caseReports.generateNarrative>) {
    return caseReports.generateNarrative(this.aiCtx, ...args);
  }

  executiveSummary(caseId: string): Promise<ExecSummary> {
    return caseReports.executiveSummary(this.aiCtx, caseId);
  }

  starredReport(caseId: string, starredIds: string[]): Promise<StarredSummaryResult> {
    return viewReports.starredReport(this.aiCtx, caseId, starredIds);
  }

  sessionSummary(caseId: string, sessionId: string): Promise<SessionSummaryResult> {
    return viewReports.sessionSummary(this.aiCtx, caseId, sessionId);
  }

  viewSummary(caseId: string, filters: SuperQuery, labelMap?: SuperLabelMap): Promise<StarredSummaryResult> {
    return viewReports.viewSummary(this.aiCtx, caseId, filters, labelMap);
  }

  remediationPlan(caseId: string): Promise<RemediationPlan> {
    return caseReports.remediationPlan(this.aiCtx, caseId);
  }

  hypothesisReview(caseId: string): Promise<{ reviews: HypothesisReviewItem[] }> {
    return caseReports.hypothesisReview(this.aiCtx, caseId);
  }

  suggestFalsePositiveSimilarAi(
    caseId: string,
    anchorId: string,
    anchorLabel: string,
    candidateIds: string[],
    candidateLabels: string[],
  ): Promise<string[]> {
    return analystQueries.suggestFalsePositiveSimilarAi(
      this.aiCtx,
      caseId,
      anchorId,
      anchorLabel,
      candidateIds,
      candidateLabels,
    );
  }

  deepPassPreview(caseId: string): Promise<DeepPassPreview> {
    return deepPassRun.deepPassPreview(this.aiCtx, caseId);
  }

  /** Read every graded event at the chosen floor in batches, then fold observations into one
   * synthesis. Preview uses the same ordering; cancellation records a failed run but changes no case data. */
  deepPass(...args: AiArgs<typeof deepPassRun.deepPass>): Promise<DeepPassResult> {
    return deepPassRun.deepPass(this.aiCtx, ...args);
  }

  synthesize(...args: AiArgs<typeof synthesis.synthesize>): Promise<InvestigationState> {
    return synthesis.synthesize(this.aiCtx, ...args);
  }

  secondLookPreview(
    caseId: string,
    signal?: AbortSignal,
    reader?: CaseStateReader,
  ): Promise<SecondLookPreview> {
    return secondLookRun.secondLookPreview(this.aiCtx, caseId, signal, reader);
  }

  secondLook(...args: AiArgs<typeof secondLookRun.secondLookRun>): Promise<SecondLookRunResult | null> {
    return secondLookRun.secondLookRun(this.aiCtx, ...args);
  }

  secondOpinion(...args: AiArgs<typeof secondOpinionRun.secondOpinion>): Promise<SecondOpinion> {
    return secondOpinionRun.secondOpinion(this.aiCtx, ...args);
  }

  // Accept or reject ONE second-opinion delta. The decision is recorded on the delta, and ALL currently-accepted deltas are re-applied onto the live case state (idempotent) — so an accept survives the next synthesis, and a reject changes no state.
  applySecondOpinion(
    caseId: string,
    deltaId: string,
    accept: boolean,
  ): Promise<{ record: SecondOpinion; state: InvestigationState }> {
    return secondOpinionRun.applySecondOpinion(this.aiCtx, caseId, deltaId, accept);
  }

  // Bulk accept-all / reject-all / follow-referee: decide every still-PENDING delta at once (already-decided deltas are left as the analyst set them), persist, and apply the accepted set to the case in ONE pass. "referee" leaves a delta with no referee call pending.
  applyAllSecondOpinion(
    caseId: string,
    accept: boolean | "referee",
  ): Promise<{ record: SecondOpinion; state: InvestigationState }> {
    return secondOpinionRun.applyAllSecondOpinion(this.aiCtx, caseId, accept);
  }
  // Keep or Drop an accepted decision the primary model now contradicts (#1972).
  resolveReopenedSecondOpinion(
    caseId: string,
    deltaId: string,
    keep: boolean,
  ): Promise<{ record: SecondOpinion; state: InvestigationState }> {
    return secondOpinionRun.resolveReopenedSecondOpinion(this.aiCtx, caseId, deltaId, keep);
  }
  rerunSecondOpinionReferee(...args: AiArgs<typeof secondOpinionRun.rerunSecondOpinionReferee>) {
    return secondOpinionRun.rerunSecondOpinionReferee(this.aiCtx, ...args); // #1587 — referee only
  }
}
