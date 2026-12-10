/**
 * The `AppOptions` literal a real server run hands to `createApp` — ~120 members binding every store
 * and client to the live-broadcast callbacks that push their changes to open dashboards. Lifted out
 * of startServer by #416.
 *
 * WHAT THE `on*` CALLBACKS ARE. Each is "this thing changed, tell the browsers looking at this
 * case", and they are supplied HERE rather than inside createApp because the LiveHub is a
 * startServer-owned object: a test builds an app with no hub and simply omits them, and every
 * `options.onX?.(...)` call site becomes a no-op. That is the whole reason AppOptions is ~90
 * optional members instead of a required config — the optionality IS the test seam.
 *
 * BROADCAST SCOPE IS DELIBERATE per callback. Most are `broadcastTo(caseId, …)` — only the
 * dashboards viewing that case care. Capture and import ingest are `broadcastCaseSignal`, so a
 * dashboard viewing a DIFFERENT case can warn that evidence is arriving for another one (the
 * capture extension pointed at a case the analyst is not looking at); in team mode only users with
 * a role on that case receive it (#3193). The case lifecycle push is `broadcastAll` (#2443): every
 * dashboard's case list shows every case's status, so all of them re-read it. It is BARE — no case id, no status — so a team-mode socket learns nothing about a
 * case it cannot read; each dashboard re-reads GET /cases under its own access rules.
 */
import { createStateBroadcaster } from "./stateBroadcast.js";
import type { AppOptions } from "./appOptions.js";
import type { RuntimeStores } from "./runtimeStores.js";
import { listCaseIdsSync, runServerSetSeed } from "./serverSetMigration.js";
import { serverSetMigrationMarker, serverSetStoreDir } from "../integrations/serverSets/storePath.js";
import type { TeamAuth } from "../auth/teamAuth.js";
import type { AnalysisPipeline } from "../analysis/pipeline.js";
import type { BulkImportSink } from "../analysis/ingest/velociraptorBulk.js";
import type { AIProvider } from "../providers/provider.js";
import type { OcrRunner } from "../analysis/ocrRedact.js";
import type { BackupManager } from "../storage/backupManager.js";
import { listCollectorBuildSecrets } from "../analysis/collectorBuildStore.js";
import type { EvidenceIntegrityMonitor } from "../analysis/custodyIntegrity.js";
import type { PreflightReport } from "../analysis/preflight.js";
import { TesseractOcrRunner } from "../analysis/ocrRedact.js";
import { JiraExportStore } from "../integrations/jira/jiraExportStore.js";
import { ServiceNowExportStore } from "../integrations/servicenow/servicenowExportStore.js";
import {
  buildEnrichmentProviders,
  buildEnrichProviderDelayMap,
  buildCustomerExposureProviders,
} from "./enrichmentProviders.js";
import {
  buildClickUpClient,
  buildJiraClient,
  buildMispPushClient,
  buildNotionClient,
  buildServiceNowClient,
  clickupOptions,
  jiraOptions,
  mispPushOptions,
  notionPushOptions,
  servicenowOptions,
} from "./integrationClients.js";
import { createServerClients } from "./serverSetClients.js";
import { buildProvider } from "./aiProviders.js";
import { snapshotAiStartup } from "../analysis/aiRestartPending.js";
import { buildWatsonProvider } from "./watsonProvider.js";
import { createWatsonCaseEvents } from "./watsonCaseEvents.js";
import { createWatsonMirrorLink, stopMirroringLockedCase } from "./watsonMirrorWiring.js";
import { logActivity } from "../analysis/activityLog.js";
import { noteWatsonFleetResult } from "./watsonVeloResults.js";
import { AiControlStore } from "../analysis/aiControl.js";
import { spawnToolRunner } from "../integrations/tools/toolRunner.js";
import { parseAllowedOrigins, parseAllowedHosts, parseAllowedHostSuffixes } from "../http/originGuard.js";
import { resolveHuntPlatforms } from "../analysis/huntPlatforms.js";
import { numEnv } from "./env.js";
import { HUNT_QUERY_TIMEOUT_ENV, resolveHuntQueryTimeoutMs } from "../analysis/huntQueryTimeout.js";
import { cloudTransportFromEnv } from "./cloudTransportEnv.js";
import { createCheckClientFactory } from "../integrations/cloudCheck/checkClients.js";
import { runCloudAccountCheck } from "../integrations/cloudCheck/runCloudCheck.js";
import { redactAiStatusEvent } from "./aiStatusRedact.js";
import { createAiStatusHandler } from "./aiStatusHandler.js";
import { caseJobRest } from "./aiStatusIdleGate.js";
import { getServerLogger, warnLine } from "../logging/serverLogger.js";
import { fleetInventoryDir } from "../analysis/velociraptorClientStore.js";
import { createTempArtifactRegistries } from "../integrations/velociraptor/tempArtifactRegistry.js";
import { suzakuRuleStore } from "./sigmaRules.js";

export interface AppWiringDeps {
  teamAuth?: TeamAuth;
  pipeline: AnalysisPipeline;
  /** The VISION provider; its presence is what `aiConfigured` reports. */
  provider?: AIProvider;
  secondOpinionProvider?: AIProvider;
  /** The pipeline's OCR runner — undefined when the vision model is local. See aiRuntime.ts. */
  ocrRunner?: OcrRunner;
  bulkImportSink?: BulkImportSink;
  backupManager: BackupManager;
  integrityMonitor: EvidenceIntegrityMonitor;
  /** Called once by createApp with the preflight runner; startServer fires it after listen(). */
  onPreflightReady: (run: () => Promise<PreflightReport>) => void;
}

export function buildAppOptions(rt: RuntimeStores, deps: AppWiringDeps): AppOptions {
  // Before the integration clients below: seed the "Default" server set from the current DFIR_* settings.
  runServerSetSeed(rt.serverSetStore, process.env, {
    caseIds: listCaseIdsSync(rt.store.casesRoot),
    storeDir: serverSetStoreDir(rt.store.casesRoot),
    log: warnLine, // both lines it can write are warnings: an unreadable store, a store gone empty
    inventoryDir: fleetInventoryDir(rt.store.casesRoot),
    markerPath: serverSetMigrationMarker(rt.store.casesRoot),
  });
  // #3334: one registry per server set, shared by the clients, the cleanup routes and the sweep.
  const veloTempArtifacts = createTempArtifactRegistries(fleetInventoryDir(rt.store.casesRoot));
  const {
    store,
    hub,
    demoMode,
    stateStore,
    stateLock,
    operationalMetrics,
    reportWriter,
    reportMetaStore,
    reportVersionStore,
    reportTemplateStore,
    reportTemplateControlStore,
    dashboardViewStore,
    taggerStore,
    rulePackStore,
    sigmaRules,
    activityLogStore,
    auditExportStore,
    auditExportCursors,
    auditExporter,
    commentsStore,
    tagsStore,
    pinnedFindingsStore,
    findingWorkflowStore,
    findingOutcomeStore,
    findingSeverityRestoreStore,
    remediationStore,
    servedLocationStore,
    sensitiveLocationStore,
    notebookStore,
    watsonChatStore,
    hypothesisStore,
    learnedPatternStore,
    sourceTrustStore,
    clockSkewStore,
    dwellWindowStore,
    superTimelineStore,
    authObservationStore,
    cloudRecordStore,
    starredReportStore,
    forensicGateControlStore,
    custodyStore,
    confidenceControlStore,
    complianceControlStore,
    playbookStore,
    playbookHuntStore,
    playbookControlStore,
    findingTaskStore,
    assetOverridesStore,
    hostDuplicateDismissalStore,
    lateralPathDismissStore,
    iocAliasStore,
    synthMetaStore,
    analysisRunStore,
    aiCostStore,
    correlationProfileStore,
    secondOpinionStore,
    importMetaStore,
    dropStatusStore,
    customToolStore,
    mcpServerStore,
    importUndoStore,
    jobManager,
    onJobChange,
    clientInventoryFor,
    velociraptorClientStore,
    artifactBundleStore,
    iocWhitelistStore,
    importerStore,
    nsrlStore,
    nsrlDb,
    nsrlDbConfigFile,
    nsrlDbEnvManaged,
    kevStore,
    veloHuntStore,
    huntOutcomeStore,
    huntRunSnapshotStore,
    veloMonitorStore,
    veloMonitorPollSeconds,
    pushToken,
    pushTokenStore,
    irisExportStore,
    templateStore,
    incidentTypeStore,
    collectionPlanStore,
    hostScopeStore,
    evidenceAttestationStore,
    collectionGenerationStore,
    mobileBackupGenerationStore,
    huntRequirementStore,
    attributionAssertionStore,
    staticReportAttestationStore,
    notionExportStore,
    clickupExportStore,
    notificationStore,
    slashCommandChannelStore,
    watsonMirrorStore,
    notifier,
    dashboardBaseUrl,
    updateCheckStore,
    appVersion,
    updateRepo,
    cloudCollectProviders,
    cloudQueryUsage,
    cloudQueryBudget,
  } = rt;
  // Case events Watson hears about; createApp attaches the shared reaction scheduler (spec §4.6).
  const watsonEvents = createWatsonCaseEvents(watsonChatStore, tagsStore, new AiControlStore(store));
  const watsonMirrorLink = createWatsonMirrorLink(); // #2647: createApp attaches the Telegram mirror
  const mirrorOffAudit = (caseId: string, detail: string): void =>
    void logActivity(activityLogStore, undefined, caseId, {
      actor: "telegram-mirror",
      category: "collaboration",
      action: "watson-mirror-auto-off",
      detail,
    });
  const {
    teamAuth,
    pipeline,
    provider,
    secondOpinionProvider,
    ocrRunner,
    backupManager,
    integrityMonitor,
    onPreflightReady,
  } = deps;

  // Live synthesis on by default — set DFIR_AI_AUTO_SYNTHESIZE=off to disable.
  const autoSynthesize = (process.env.DFIR_AI_AUTO_SYNTHESIZE ?? "on").toLowerCase() !== "off";
  const autoSynthesizeDebounceMs = Number(process.env.DFIR_AI_AUTO_SYNTHESIZE_MS) || 8000;
  // Safety-net flush: drain any non-empty capture buffer on this interval so a lone `timer`/`click`
  // screenshot is still analyzed instead of waiting for a full window. Default 5 min in createApp;
  // set DFIR_FLUSH_INTERVAL_MS=0 to disable it entirely.
  const flushIntervalMs =
    process.env.DFIR_FLUSH_INTERVAL_MS === "0" ? 0 : Number(process.env.DFIR_FLUSH_INTERVAL_MS) || undefined;

  return {
    teamAuth,
    pipeline,
    aiConfigured: Boolean(provider),
    flushIntervalMs,
    stateStore,
    operationalMetrics,
    liveConnectionCount: () => hub.connectionCount(),
    stateLock,
    reportWriter,
    // The redacted-export route needs OCR even when the vision model is local (the pipeline's
    // ocrRunner is undefined in that case), so give createApp its own always-available runner.
    ocrRunner: ocrRunner ?? new TesseractOcrRunner(),
    reportMetaStore,
    reportVersionStore,
    reportTemplateStore,
    reportTemplateControlStore,
    dashboardViewStore,
    taggerStore,
    sigmaRuleStore: sigmaRules,
    suzakuRuleStore: suzakuRuleStore(),
    rulePackStore,
    onReportTemplate: (caseId) => hub.broadcastTo(caseId, { type: "report_template_changed" }),
    onCasePasswordChanged: (caseId) => {
      hub.dropCase(caseId);
      stopMirroringLockedCase(watsonMirrorStore, mirrorOffAudit, caseId); // #2647
    },
    onCaseLifecycle: () => hub.broadcastAll({ type: "case_lifecycle_changed" }),
    activityLogStore,
    auditExportStore,
    auditExportCursors,
    auditExporter,
    // One append does two things: it pings the dashboard, and it hands the case to the SIEM
    // exporter. Fire-and-forget with an explicit catch — an unreachable collector must never turn
    // an analyst's action into a failed request, and the exporter holds its durable position on a
    // failure so the entry goes on the next append or on the next restart (#929).
    onActivity: (caseId) => {
      hub.broadcastTo(caseId, { type: "activity_changed" });
      void auditExporter?.exportCase(caseId).catch(() => {
        /* already recorded in the exporter's status and the server log */
      });
    },
    commentsStore,
    onComments: (caseId) => hub.broadcastTo(caseId, { type: "comments_changed" }),
    tagsStore,
    onTags: (caseId) => {
      hub.broadcastTo(caseId, { type: "tags_changed" });
      watsonEvents.tagsChanged(caseId);
    },
    pinnedFindingsStore,
    onPins: (caseId) => hub.broadcastTo(caseId, { type: "pins_changed" }),
    findingWorkflowStore,
    onFindingWorkflow: (caseId) => hub.broadcastTo(caseId, { type: "finding_workflow_changed" }),
    findingOutcomeStore,
    onFindingOutcome: (caseId) => hub.broadcastTo(caseId, { type: "finding_outcome_changed" }),
    findingSeverityRestoreStore,
    remediationStore,
    servedLocationStore,
    sensitiveLocationStore,
    notebookStore,
    onNotebook: (caseId) => {
      hub.broadcastTo(caseId, { type: "notebook_changed" });
      watsonEvents.notebookChanged(caseId);
    },
    watsonChatStore,
    onWatsonReactorReady: watsonEvents.attach,
    watsonProvider: () => buildWatsonProvider(process.env),
    onWatsonMirrorReady: watsonMirrorLink.attach,
    onWatson: (caseId) => {
      hub.broadcastTo(caseId, { type: "watson_changed" });
      watsonMirrorLink.notify(caseId); // #2647: the Telegram mirror sends the new turns
    },
    hypothesisStore,
    onHypotheses: (caseId) => hub.broadcastTo(caseId, { type: "hypotheses_changed" }),
    learnedPatternStore,
    onLearnedPatterns: (caseId) => hub.broadcastTo(caseId, { type: "learned_patterns_changed" }),
    sourceTrustStore,
    clockSkewStore,
    onClockSkew: (caseId) => hub.broadcastTo(caseId, { type: "clock_skew_changed" }),
    onSourceTrust: (caseId) => hub.broadcastTo(caseId, { type: "source_trust_changed" }),
    dwellWindowStore,
    onDwellWindow: (caseId) => hub.broadcastTo(caseId, { type: "dwell_window_changed" }),
    superTimelineStore,
    onSuperTimeline: (caseId) => hub.broadcastTo(caseId, { type: "super_timeline_changed" }),
    authObservationStore,
    cloudRecordStore,
    starredReportStore,
    forensicGateControlStore,
    onForensicGate: (caseId) => hub.broadcastTo(caseId, { type: "forensic_gate_changed" }),
    bulkImportSink: deps.bulkImportSink,
    custodyStore,
    integrityMonitor,
    confidenceControlStore,
    onConfidenceControl: (caseId) => hub.broadcastTo(caseId, { type: "confidence_control_changed" }),
    complianceControlStore,
    playbookStore,
    playbookHuntStore,
    playbookControlStore,
    findingTaskStore,
    onPlaybook: (caseId) => hub.broadcastTo(caseId, { type: "playbook_changed" }),
    assetOverridesStore,
    onAssetOverrides: (caseId) => hub.broadcastTo(caseId, { type: "asset_overrides_changed" }),
    hostDuplicateDismissalStore,
    lateralPathDismissStore,
    iocAliasStore,
    onIocMerge: (caseId) => hub.broadcastTo(caseId, { type: "ioc_merge_changed" }),
    onFalsePositive: (caseId) => hub.broadcastTo(caseId, { type: "false_positive_changed" }),
    onScope: (caseId, scope) => hub.broadcastTo(caseId, { type: "scope_changed", ...scope }),
    synthMetaStore,
    analysisRunStore,
    aiCostStore,
    correlationProfileStore,
    secondOpinionStore,
    secondOpinionEnabled: Boolean(secondOpinionProvider),
    secondOpinionThinking: Boolean(secondOpinionProvider?.supportsThinking),
    onSecondOpinion: (caseId) => hub.broadcastTo(caseId, { type: "second_opinion_changed" }),
    importMetaStore,
    onImportMeta: (caseId, change) => {
      hub.broadcastTo(caseId, { type: "import_meta_changed" });
      watsonEvents.importChanged(caseId, change?.step);
    },
    dropStatusStore,
    onDropStatus: (caseId) => hub.broadcastTo(caseId, { type: "drop_status_changed" }),
    onHostDuplicates: (caseId) => hub.broadcastTo(caseId, { type: "host_duplicates_changed" }),
    // External forensic tools (#211): the real spawn runner (tests inject a stub). Config is read live
    // from DFIR_TOOL_* env, so a tool is off until its binary is set — no gating client to build.
    toolRunner: spawnToolRunner(),
    customToolStore,
    // MCP policy (#296). No gating client: the companion holds no credentials and reaches every
    // server through Claude Code, which must be installed and configured on this host.
    mcpServerStore,
    // Extra browser origins permitted past the origin guard (#211), beyond the extension and
    // loopback. Comma-separated, e.g. "https://soc.example.com".
    allowedOrigins: parseAllowedOrigins(process.env.DFIR_ALLOWED_ORIGINS),
    // Extra hostnames this companion answers to (#280), beyond loopback and bare IP addresses.
    // Only a deployment reached through a NAME needs these — e.g. "dfir.example.com", or the
    // suffix ".lab.example.com" where the platform mints a fresh hostname per session.
    allowedHosts: parseAllowedHosts(process.env.DFIR_ALLOWED_HOSTS),
    allowedHostSuffixes: parseAllowedHostSuffixes(process.env.DFIR_ALLOWED_HOST_SUFFIXES),
    importUndoStore,
    onImportUndo: (caseId) => hub.broadcastTo(caseId, { type: "import_undo_changed" }),
    jobManager,
    autoSynthesize,
    autoSynthesizeDebounceMs,
    huntQueryTimeoutMs: resolveHuntQueryTimeoutMs(process.env[HUNT_QUERY_TIMEOUT_ENV]),
    // `detail` may be a raw err.message with an absolute path in it — redacted once here for every
    // caller, the WebSocket twin of the HTTP-side errorPathRedactor (#1029).
    // The handler (composition/aiStatusHandler.ts) also logs throttled "[import] … done/total"
    // progress lines with the caseId, so a stuck import's last line is in the case log (#1438).
    onAiStatus: createAiStatusHandler({
      broadcast: (caseId, redacted) => hub.broadcastTo(caseId, { type: "ai_status", ...redacted }),
      logger: getServerLogger,
      redact: (event) => redactAiStatusEvent(event, [store.casesRoot]),
      // #2406: "idle" reaches the dashboard only once the case has no job running.
      jobs: { jobsAtRest: (caseId) => caseJobRest(jobManager.list(caseId)), subscribeJobs: onJobChange },
    }),
    // Broadcast to every dashboard whose user can read the case, so one viewing a different case
    // can warn that captures are arriving here (the capture extension is pointed at a case the
    // analyst isn't looking at). Team-mode users with no role on the case never see it (#3193).
    onCapture: (caseId) => hub.broadcastCaseSignal(caseId, { type: "capture_ingest", caseId }),
    onImport: (caseId) => hub.broadcastCaseSignal(caseId, { type: "import_ingest", caseId }),
    onState: (s) => hub.broadcast(s),
    onStateChanged: createStateBroadcaster({
      notify: (caseId) => hub.notifyStateChanged(caseId),
      hasSubscribers: (caseId) => hub.hasSubscribers(caseId),
    }),
    enrichmentProviders: buildEnrichmentProviders(),
    enrichDelayMs: Number(process.env.DFIR_ENRICH_DELAY_MS) || undefined,
    enrichProviderDelayMs: buildEnrichProviderDelayMap(),
    // #78: ± jitter on the inter-call wait, and bounded retry-with-backoff on a 429 (honouring
    // Retry-After) instead of a single rate-limit hit aborting the lookup.
    // NOTE: parse with `numEnv` (not `Number(x) || undefined`) so an explicit "0" is honored —
    // `Number("0") || undefined` is `undefined` (0 is falsy), which silently fell back to the
    // hardcoded default. An operator who set DFIR_ENRICH_RETRIES=0 to disable 429 retry still
    // got 2 retries (#5). The poller's `=== "0"` special-case is now unified here too.
    enrichJitterMs: numEnv("DFIR_ENRICH_JITTER_MS"),
    enrichRetries: numEnv("DFIR_ENRICH_RETRIES"),
    enrichRetryBackoffMs: numEnv("DFIR_ENRICH_RETRY_BACKOFF_MS"),
    enrichMaxIocs: numEnv("DFIR_ENRICH_MAX"),
    enrichMaxBatches: numEnv("DFIR_ENRICH_MAX_BATCHES"),
    customerExposureProviders: buildCustomerExposureProviders(),
    customerExposureDelayMs: numEnv("DFIR_EXPOSURE_DELAY_MS"),
    // Reachability gate: probe a self-hosted MISP/YETI before sending IOCs, cached this long
    // (default 60s in the cache). The poller re-checks down servers on the same cadence and
    // auto-resumes skipped cases on recovery — set DFIR_ENRICH_HEALTH_POLL_MS=0 to disable it.
    enrichHealthTtlMs: numEnv("DFIR_ENRICH_HEALTH_TTL_MS"),
    enrichHealthPollMs: numEnv("DFIR_ENRICH_HEALTH_POLL_MS") ?? 60_000,
    serverClients: createServerClients(rt.serverSetStore, process.env, undefined, {
      tempArtifacts: veloTempArtifacts,
    }),
    serverSetStore: rt.serverSetStore,
    veloTempArtifacts,
    cloudAccountVault: rt.cloudAccountVault,
    // A fresh transport per check, so saved DFIR_CLOUD_* settings apply without a restart.
    cloudCheck: (account, request) =>
      runCloudAccountCheck(account, request, () => createCheckClientFactory(cloudTransportFromEnv())),
    cloudCollectProviders,
    cloudQueryUsage,
    cloudQueryBudget,
    clientInventoryFor,
    velociraptorClientStore,
    artifactBundleStore,
    collectorBuildSecrets: listCollectorBuildSecrets, // the offline collection import tries these (#3336)
    iocWhitelistStore,
    importerStore,
    onImporters: () => hub.broadcastAll({ type: "importers_changed" }),
    nsrlStore,
    nsrlDb,
    nsrlDbConfigFile,
    nsrlDbEnvManaged,
    kevStore,
    veloHuntStore,
    huntInventoryStore: rt.huntInventoryStore,
    huntGradingDeps: rt.huntGradingDeps,
    clientProfileStore: rt.clientProfileStore,
    huntClientLinkStore: rt.huntClientLinkStore,
    huntOutcomeStore,
    huntRunSnapshotStore,
    onVeloHunt: (caseId) => hub.broadcastTo(caseId, { type: "velo_hunt_changed" }),
    onVeloHuntCollected: (caseId, r) =>
      void noteWatsonFleetResult(watsonChatStore, watsonEvents.wake, caseId, r, warnLine),
    veloMonitorStore,
    onVeloMonitor: (caseId) => hub.broadcastTo(caseId, { type: "velo_monitor_changed" }),
    veloMonitorPollSeconds,
    pushToken,
    pushTokenStore,
    onPushToken: (caseId) => hub.broadcastTo(caseId, { type: "push_token_changed" }),
    // Trim the dashboard's hunt-query modal to the tools this team runs (default: all).
    huntPlatforms: resolveHuntPlatforms(process.env.DFIR_HUNT_PLATFORMS),
    irisExportStore,
    templateStore,
    incidentTypeStore,
    collectionPlanStore,
    hostScopeStore,
    evidenceAttestationStore,
    collectionGenerationStore,
    mobileBackupGenerationStore,
    huntRequirementStore,
    attributionAssertionStore,
    staticReportAttestationStore,
    mispPushClient: buildMispPushClient(),
    mispPushOptions: mispPushOptions(),
    notionClient: buildNotionClient(),
    notionOptions: notionPushOptions(),
    notionExportStore,
    clickupClient: buildClickUpClient(),
    clickupExportStore,
    clickupOptions: clickupOptions(),
    jiraClient: buildJiraClient(),
    jiraExportStore: new JiraExportStore(store),
    jiraOptions: jiraOptions(),
    servicenowClient: buildServiceNowClient(),
    servicenowExportStore: new ServiceNowExportStore(store),
    servicenowOptions: servicenowOptions(),
    notificationStore,
    slashCommandChannelStore,
    watsonMirrorStore,
    telegramPolling: (process.env.DFIR_TELEGRAM_POLL ?? "").trim().toLowerCase() === "on",
    slackSocketMode: (process.env.DFIR_SLACK_SOCKET_MODE ?? "").trim().toLowerCase() === "on",
    notifier,
    notifyEmailEnabled: true,
    dashboardBaseUrl,
    // Diagnostics AI connectivity test (#118): rebuild a provider from the CURRENT env each call,
    // so a key/model saved via Settings is reflected even before a server restart.
    aiTestProvider: () => buildProvider(),
    // #3121: startServer calls this right after buildAiRuntime, so process.env is still the env the
    // pipeline's models were built from. Diagnostics compares later saves against it.
    aiStartup: snapshotAiStartup(process.env),
    updateCheckStore,
    appVersion,
    updateCheckEnv: process.env.DFIR_UPDATE_CHECK,
    updateRepo,
    demoMode,
    backupManager,
    // Pre-flight (#179): fire the checks once the server is listening (startServer does that).
    onPreflightReady,
  };
}
