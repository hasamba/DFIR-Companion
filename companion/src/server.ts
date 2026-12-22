import express, { type Express } from "express";
// Patch Express 4's router so async route handlers that throw or reject are forwarded to the
// terminal error middleware (see the end of createApp) instead of hanging the client connection
// or surfacing an UnhandledPromiseRejection. Side-effect-only import; must load before any route
// is registered, so it stays at the top with express itself.
import "express-async-errors";
import { config as loadDotenv } from "dotenv";
import { isAbsolute, resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { CaseStore } from "./storage/caseStore.js";
import { expandHome } from "./storage/expandHome.js";
import { restrictToOwner } from "./storage/restrictToOwner.js";
import type { RouteContext } from "./routes/context.js";
import { loadOrCreateInstanceSecret } from "./analysis/instanceSecret.js";
import { ImportLock } from "./analysis/importLock.js";
import { createCaseImportMemoryGuard } from "./analysis/importMemoryGuard.js";
import { resolveEnvFilePath } from "./settings/envManager.js";
import { createImportTaggers } from "./composition/importTaggers.js";
import {
  isHostAllowed,
  parseAllowedOrigins,
  parseAllowedHosts,
  parseAllowedHostSuffixes,
} from "./http/originGuard.js";
import { listenProxySafe } from "./http/keepAlive.js";
import { listenHttps } from "./http/httpsListener.js";
import { prepareHttps, startHttpsSideTasks } from "./http/httpsStartup.js";
import { registerTlsRoutes } from "./routes/tlsRoutes.js";
import { registerIconRoutes } from "./routes/iconRoutes.js";
import {
  describeUnauthenticatedExposure,
  isLoopbackBinding,
  resolveTeamAuthConfig,
} from "./auth/authConfig.js";
import { isSeaRuntime } from "./serverAssets.js";
import type { PreflightReport } from "./analysis/preflight.js";
import { logLine, warnLine, getServerLogger } from "./logging/serverLogger.js";
import { buildStartupBanner } from "./logging/startupBanner.js";
import { withFingerprintIndex, fingerprintStoreFor } from "./analysis/ai/watson/velo/fingerprintIndex.js";
import { recoverWatsonLaunches } from "./composition/watsonVeloRecovery.js";
import { decideLeftoverPresses } from "./routes/watsonMirrorCallback.js";
import { createAppWatsonFlowWatcher } from "./composition/watsonVeloResultsWiring.js";
import { setCaseWriteRefusalReporter } from "./storage/caseIncarnation.js";
import { installUnhandledRejectionNet } from "./logging/unhandledRejectionNet.js";
import { installUncaughtExceptionNet } from "./logging/uncaughtExceptionNet.js";
import { installGracefulShutdown } from "./composition/gracefulShutdown.js";
import {
  mountRequestPipeline,
  createUnlockStateReader,
  mountTerminalHandlers,
} from "./composition/httpStack.js";
import { registerAllRoutes } from "./composition/routeRegistry.js";
import { createRuntimeStores } from "./composition/runtimeStores.js";
import { startMaintenanceTasks, startPostListenTasks } from "./composition/maintenanceTasks.js";
import { cloudCollectStartupRecoverers } from "./composition/cloudCollectRecovery.js";
import { ungradedRowRecovery } from "./composition/ungradedRecovery.js";
import { buildAiRuntime } from "./composition/aiRuntime.js";
import { buildBulkImportSink } from "./composition/bulkImportSink.js";
import { IocAttributionStore } from "./analysis/iocAttributionStore.js";
import { buildAppOptions } from "./composition/appWiring.js";
import { unavailableServerClients } from "./composition/serverSetClients.js";
import { createStateBroadcaster } from "./composition/stateBroadcast.js";
import { createDiagnosticsRings } from "./composition/diagnosticsRings.js";
import { createCaseAppliers } from "./composition/caseAppliers.js";
import { createEnrichmentEngine } from "./composition/enrichment.js";
import { createCaptureAnalysis } from "./composition/captureAnalysis.js";
import { createAppWatsonReactor } from "./composition/watsonReactorWiring.js";
import { createImportIngest } from "./composition/importIngest.js";
import { createExternalTools } from "./composition/externalTools.js";
import { createDropFolder } from "./composition/dropFolder.js";
import { createVeloMonitors } from "./composition/veloMonitors.js";
import { createVeloHunts } from "./composition/veloHunts.js";
import { createVeloExternalIngest } from "./composition/veloExternalIngest.js";
import { createSettingsReload } from "./composition/settingsReload.js";
import { createCaseNotifier } from "./composition/caseNotifier.js";
import { createOcrIndexer } from "./composition/ocrIndexer.js";
import { createAiControlCache } from "./composition/aiControlCache.js";
import { jobModelResolver } from "./composition/jobModel.js";
import { servedModels } from "./analysis/servedModels.js";
import { createAiStatusRefresh, createConclusionsOutOfDate } from "./composition/conclusionsOutOfDate.js";

// Re-exported so the five push scripts (scripts/push-*.ts, scripts/import-iris.ts) and the wiring
// tests keep importing them from `src/server.js` — the extraction moved the definitions, not the
// public surface (#384).
export { tlsConnectFor, tlsFetchFor } from "./composition/tlsFetch.js";
export {
  buildClickUpClient,
  buildIrisClient,
  buildJiraClient,
  buildMispPushClient,
  buildNotionClient,
  buildServiceNowClient,
  buildTimesketchClient,
  clickupOptions,
  irisPushOptions,
  jiraOptions,
  mispPushOptions,
  notionPushOptions,
  servicenowOptions,
  timesketchPushOptions,
} from "./composition/integrationClients.js";

// Server logging. A single shared Logger tees every line to the console AND to log files (a global
// session log + per-case logs). The binding moved to logging/serverLogger.ts (#384) so that
// src/composition/ can warn without importing server.ts — see that file for why. Re-exported here
// because tests and the settings-reload path reach for these at `src/server.js`.
export { setServerLogger, getServerLogger } from "./logging/serverLogger.js";

// `AppOptions` (the createApp injection bag) and the AI-status event shape moved to
// composition/appOptions.ts (#416). 417 lines of pure type surface, plus the ~70-module import
// block that existed only to name it. Re-exported here so routes/context.ts,
// routes/presidioApproval.ts and the tests keep importing them from `src/server.js` — the
// definitions moved, the public surface did not, exactly as #384 did above.
export type { AiStatus, AiPhase, AiStatusEvent, AppOptions } from "./composition/appOptions.js";
import type { AppOptions } from "./composition/appOptions.js";

export function createApp(store: CaseStore, options: AppOptions = {}): Express {
  const app = express();
  // A deleted or replaced case's late write is refused and dropped; say so in the log (#1855).
  setCaseWriteRefusalReporter((err) => warnLine(`[cases] ${err.message}`));
  // Signs/verifies case-unlock cookies (issue: case password protection). Persisted next to
  // the cases root so "remember on this computer" survives a server restart.
  const instanceSecret = loadOrCreateInstanceSecret(store.casesRoot);
  const hasAiProvider = (): boolean => options.aiConfigured ?? Boolean(options.pipeline?.hasAiProvider());
  // Serialize the load->save critical section for a case's investigation state so concurrent
  // mutations (a manual event/IOC add while background enrichment or re-synthesis saves)
  // cannot clobber each other (lost update). No-op when no StateLock is wired (tests).
  const runStateExclusive = <T>(caseId: string, fn: () => Promise<T>): Promise<T> =>
    options.stateLock ? options.stateLock.runExclusive(caseId, fn) : fn();
  // One import writer per case, across EVERY import path (routes, /push + MCP ingest, monitors, hunt
  // collects). Unlike the state lock this one is never optional: an import's "+N events" and its undo
  // checkpoint are only correct if nothing else writes inside its section. See analysis/importLock.ts.
  // #1874: the memory guard admits each import section; startServer passes the one its bulk importer
  // re-checks against (#2812).
  const importLock =
    options.importLock ??
    new ImportLock(options.importMemoryGuard ?? createCaseImportMemoryGuard(options.stateStore));

  // Name the model on every AI job the jobs popover lists (#633 follow-up). Installed here because
  // this is the first place holding BOTH the job manager and the pipeline whose provider answers
  // the question. See composition/jobModel.ts for what counts as an AI job and why.
  options.jobManager?.useModelResolver(jobModelResolver(options.pipeline));
  options.jobManager?.useServedModels(servedModels); // #1601: stamp the version each AI job ran on

  // The content tagger every import site fires, and the held tagger for a Watson paste's rows (#2918).
  const { autoTagImported, tagHeld } = createImportTaggers({ options, store, runStateExclusive, logLine });

  // Diagnostics runtime state (#118): the capped error rings + per-importer health behind the
  // Health/Diagnostics page. See composition/diagnosticsRings.ts for why redaction is on the way in.
  const {
    appStartedAt,
    recentImportFailures,
    recentAiErrors,
    importerRunStats,
    redactErr,
    recordImportFailure,
    recordAiError,
    recordImporterRun,
  } = createDiagnosticsRings(store.casesRoot);

  // Fire a notification event to all matching channels, deep-linked back to the case dashboard.
  // Best-effort, fire-and-forget: a transport failure NEVER bubbles into the request that triggered
  // it (notifications are a side channel). See composition/caseNotifier.ts.
  const dispatchNotify = createCaseNotifier(options);

  // Every layer a request traverses before it reaches a route — origin guard, CSP, demo gate,
  // request log, metrics, body parsers, error redaction, team auth and the per-case gates. Their
  // ORDER is the contract; see composition/httpStack.ts.
  mountRequestPipeline(app, { store, options, instanceSecret });
  const readUnlockState = createUnlockStateReader(instanceSecret);

  // Screenshot OCR full-text search index (#176): background, queued, best-effort — never on the
  // /captures hot path. See composition/ocrIndexer.ts.
  const { indexCaptureText } = createOcrIndexer({ store, ocrRunner: options.ocrRunner });

  // Per-case AI on/off + last-analyzed sequence, write-through cached over the on-disk store.
  // See composition/aiControlCache.ts.
  const { getControl, setControl } = createAiControlCache(store);

  // ── The services createApp composes ────────────────────────────────────────────────────────────
  // Each is a factory in src/composition/ taking its dependencies BY NAME (#416). They are built in
  // dependency order, and all of them before the RouteContext literal below — the ordering is load-
  // bearing now that these are `const`s rather than the hoisted `function` declarations they used to
  // be. Where a genuine cycle exists (a service the routes rebind at runtime, or one that reaches
  // back into a later one) the dependency is passed as a thunk, exactly as RouteContext does.

  // The active NSRL RDS SQLite connection (#63). Mutable: the Settings → NSRL connect/disconnect
  // routes can swap it at runtime (unless env-managed). Starts from the startup-resolved DB.
  let nsrlDb = options.nsrlDb;

  const appliers = createCaseAppliers({ store, options, runStateExclusive, nsrlDb: () => nsrlDb });
  const enrichment = createEnrichmentEngine({ store, options, runStateExclusive });
  const analysis = createCaptureAnalysis({
    store,
    options,
    hasAiProvider,
    getControl,
    setControl,
    recordAiError,
    autoEnrichIfEnabled: enrichment.autoEnrichIfEnabled,
    dispatchNotify,
  });
  const imports = createImportIngest({
    store,
    options,
    runStateExclusive,
    importLock,
    recordImporterRun,
    redactErr,
    autoTagImported,
    tagHeld,
    getControl,
    applyWhitelistToCase: appliers.applyWhitelistToCase,
    applyNsrlToCase: appliers.applyNsrlToCase,
    applyDeobfuscationToCase: appliers.applyDeobfuscationToCase,
    resynthesizeInBackground: analysis.resynthesizeInBackground,
    pushImportCheckpoint: appliers.pushImportCheckpoint,
  });
  const tools = createExternalTools({
    store,
    options,
    resolveImportKind: imports.resolveImportKind,
    ingestStreamed: imports.ingestStreamed,
    persistRawEvidence: imports.persistRawEvidence,
  });
  options.onSocratesRecoveryReady?.(tools.resumeSocratesJobs); // #2408: startServer runs it after listen()
  options.onPlaybookSyncReady?.(appliers.syncPlaybookAfterSynthesis); // #3494: rebuilt after synthesis
  const drops = createDropFolder({
    ...{ store, options },
    ...{ hasAiProvider, getControl, recordImportFailure, dispatchNotify },
    resolveImportKind: imports.resolveImportKind,
    ingestStreamed: imports.ingestStreamed,
    ingestMacLoginItemBinary: imports.ingestMacLoginItemStreamed,
    ingestDiskFile: imports.ingestDiskFile,
    dropBatch: imports.dropBatch, // #2540
    liveToolConfigs: tools.liveToolConfigs,
    resolveToolForExt: tools.resolveToolForExt,
    rawExtClaimed: tools.rawExtClaimed,
    runDropToolAndIngest: tools.runDropToolAndIngest,
    ...{ indexCaptureText, captureBuffers: analysis.captureBuffers, flush: analysis.flush },
    admitImport: (caseId, hint) => importLock.admitWithoutSection(caseId, hint), // #2785
    ingestVeloArtifactMap: (...a) => externalIngest.ingestVeloArtifactMap(...a), // created below (#3336)
    ingestVeloArtifactFile: (...a) => externalIngest.ingestVeloArtifactFile(...a), // #3356
  });
  const monitors = createVeloMonitors({ store, options, ingestStreamed: imports.ingestStreamed });
  const markConclusionsOutOfDate = createConclusionsOutOfDate({
    store,
    options,
    synthInFlight: () => analysis.synthInFlight,
  });
  const refreshAiStatus = createAiStatusRefresh({ options, synthInFlight: () => analysis.synthInFlight });
  const hunts = createVeloHunts({
    store,
    options,
    importLock,
    runStateExclusive,
    persistEvidence: imports.persistEvidence,
    dispatchImport: imports.dispatchImport,
    resolveImportKind: imports.resolveImportKind,
    autoTagImported,
    tagHeld,
    demoteForensicForCase: imports.demoteForensicForCase,
    getControl,
    pushImportCheckpoint: appliers.pushImportCheckpoint,
    resynthesizeInBackground: analysis.resynthesizeInBackground,
    markConclusionsOutOfDate,
    recordImportFailure,
  });
  // The external hunt/flow import paths (POST .../import-external) — hunts the Companion did not
  // launch, so no job record, outcome ledger or checkpoint. See composition/veloExternalIngest.ts.
  const externalIngest = createVeloExternalIngest({
    options,
    store,
    importLock,
    runStateExclusive,
    persistEvidence: imports.persistEvidence,
    dispatchImport: imports.dispatchImport,
    resolveImportKind: imports.resolveImportKind,
    autoTagImported,
    tagHeld,
    demoteForensicForCase: imports.demoteForensicForCase,
    getControl,
    applyWhitelistToCase: appliers.applyWhitelistToCase,
    applyNsrlToCase: appliers.applyNsrlToCase,
    resynthesizeInBackground: analysis.resynthesizeInBackground,
  });
  const rebuildForPrefix = createSettingsReload({
    options,
    invalidateServerClients: () => (options.serverClients ?? unavailableServerClients).invalidate(),
    setEnrichmentProviders: enrichment.setProviders,
  });

  const ctx: RouteContext = {
    store,
    options,
    serverLogger: getServerLogger(),
    recordImportFailure,
    recordAiError,
    readUnlockState,
    appStartedAt,
    recentImportFailures,
    recentAiErrors,
    importerRunStats,
    hasAiProvider,
    // Case-lifecycle graduations (routes/caseLifecycle.ts + routes/casePassword.ts): the unlock-cookie
    // secret, the per-case state mutex, the drop-inbox creator, the importer registry-reload + precedence
    // accessor/setter — all shared with code that STAYS in createApp (see context.ts for why each was
    // graduated rather than moved).
    instanceSecret,
    runStateExclusive,
    importLock,
    ensureDropFolders: drops.ensureDropFolders,
    reloadImporters: imports.reloadImporters,
    importerPrecedence: imports.importerPrecedence,
    setImporterPrecedence: imports.setImporterPrecedence,
    rebuildForPrefix,
    getControl,
    setControl,
    backfill: analysis.backfill,
    skipHeldScreenshots: analysis.skipHeldScreenshots,
    synthesisBusy: analysis.synthesisBusy,
    flush: analysis.flush,
    indexCaptureText,
    ingestStreamed: imports.ingestStreamed,
    runToolAndIngest: tools.runToolAndIngest,
    reloadCustomTools: tools.reloadCustomTools,
    startSocratesAnalysis: tools.startSocratesAnalysis,
    socratesJobStore: tools.socratesJobStore,
    runDropToolAndIngest: tools.runDropToolAndIngest,
    resolveImportKind: () => imports.resolveImportKind,
    captureBuffers: () => analysis.captureBuffers,
    synthInFlight: () => analysis.synthInFlight,
    importerRegistry: imports.importerRegistry,
    serverClients: options.serverClients ?? unavailableServerClients,
    dispatchNotify,
    dropWatchEnabled: () => drops.watchEnabled,
    enrichmentProviders: enrichment.providers,
    enrichHealth: () => enrichment.health,
    liveToolConfigs: () => tools.liveToolConfigs,
    customTools: tools.customTools,
    dispatchImport: imports.dispatchImport,
    demoteForensicForCase: imports.demoteForensicForCase,
    demoteForensic: imports.demoteForensic,
    syncAttackerRows: imports.syncAttackerRows, // #4029
    resynthesizeInBackground: analysis.resynthesizeInBackground,
    markConclusionsOutOfDate,
    refreshAiStatus,
    pushImportCheckpoint: appliers.pushImportCheckpoint,
    applyWhitelistToCase: appliers.applyWhitelistToCase,
    applyNsrlToCase: appliers.applyNsrlToCase,
    applyDeobfuscationToCase: appliers.applyDeobfuscationToCase,
    moveDropFile: drops.moveDropFile,
    fingerprintDropFile: drops.fingerprintDropFile,
    offlineCollections: drops.offlineCollections, // #3336
    // Threat-intel enrichment engine + reachability poller (composition/enrichment.ts), reached by
    // routes/threatIntel.ts through these members; nsrlDb is live (Settings → NSRL can swap it).
    enrichInBackground: enrichment.enrichInBackground,
    autoEnrichIfEnabled: enrichment.autoEnrichIfEnabled,
    enabledProvidersFor: enrichment.enabledProvidersFor,
    atharAfterEnrich: enrichment.atharAfterEnrich,
    enrichPending: () => enrichment.pending,
    nsrlDb: () => nsrlDb,
    setNsrlDb: (db) => void (nsrlDb = db),
    // Velociraptor machinery (routes/velociraptor.ts), from composition/veloMonitors.ts + veloHunts.ts.
    refreshVeloClients: monitors.refreshVeloClients,
    resumeVeloMonitors: monitors.resumeVeloMonitors,
    resumeVeloHuntStatusPolls: hunts.resumeVeloHuntStatusPolls,
    resumeVeloHuntStatusPollsForCase: hunts.resumeVeloHuntStatusPollsForCase,
    resumeSocratesJobsForCase: tools.resumeSocratesJobsForCase,
    scheduleVeloMonitor: monitors.scheduleVeloMonitor,
    pollVeloMonitor: monitors.pollVeloMonitor,
    stopVeloMonitorTimer: monitors.stopVeloMonitorTimer,
    scheduleVeloHuntStatusPoll: hunts.scheduleVeloHuntStatusPoll,
    cancelVeloHuntTimersForCase: hunts.cancelVeloHuntTimersForCase,
    stopVeloHuntTimers: hunts.stopVeloHuntTimers,
    pollVeloHuntStatus: hunts.pollVeloHuntStatus,
    startVeloHuntCollect: hunts.startVeloHuntCollect,
    listVeloHuntJobViews: hunts.listVeloHuntJobViews,
    ingestVeloArtifactMap: externalIngest.ingestVeloArtifactMap,
    ingestVeloArtifactFile: externalIngest.ingestVeloArtifactFile,
    ingestVeloUploads: externalIngest.ingestVeloUploads,
    createVeloMonitor: monitors.createVeloMonitor,
    verifyVeloMonitorEnabled: monitors.verifyVeloMonitorEnabled,
    deleteVeloMonitor: monitors.deleteVeloMonitor,
    recordHuntDeploy: withFingerprintIndex(hunts.recordHuntDeploy, fingerprintStoreFor(store), logLine),
    syncPlaybook: appliers.syncPlaybook,
    readPlaybook: appliers.readPlaybook,
    previewPlaybook: appliers.previewPlaybook,
    loadPlaybookControl: appliers.loadPlaybookControl,
    dropSeen: () => drops.seen,
    dropScanning: () => drops.scanning,
    dropPendingLogged: () => drops.pendingLogged,
    veloHuntTimers: () => hunts.veloHuntTimers,
    watsonFlowWatcher: () => app.locals.watsonFlowWatcher, // Task 5: an applied collection's result watch
    watsonWake: (id: string) => app.locals.watsonReactor?.wake(id), // #2666: a CrowdStrike search result
    watsonMirror: () => app.locals.watsonMirror, // #2647: the Telegram mirror
  };
  // Every registerXRoutes call, in order, plus the AI rate-limit gate and the custody hook that are
  // interleaved with them. See composition/routeRegistry.ts — the order there is load-bearing.
  // app.locals is how the host reaches the outbound transports (and the Telegram mirror) to stop them.
  Object.assign(app.locals, registerAllRoutes(app, ctx));
  app.locals.captureAnalysis = analysis; // shutdown cancels its pending host-duplicate checks (#2584)
  app.locals.veloTempArtifactSweep = hunts.veloTempArtifactSweep; // #3334: shutdown stops its timers
  app.locals.regradeUngraded = ungradedRowRecovery(ctx); // #2891: run once the server listens (startServer)
  app.locals.watsonReactor = createAppWatsonReactor(ctx, analysis.synthesisBusy); // spec §4.6, one per app
  if (app.locals.watsonReactor) options.onWatsonReactorReady?.(app.locals.watsonReactor);
  app.locals.watsonFlowWatcher = createAppWatsonFlowWatcher(ctx, (id) => app.locals.watsonReactor?.wake(id));

  // Re-arm any persisted live Velociraptor monitors so streaming survives a restart (#84). Fire-and-
  // forget + self-gating (no store/client or no persisted monitors → no-op), so it's a safe no-op for
  // tests and embeddings that don't use monitoring.
  void monitors.resumeVeloMonitors();
  void hunts.resumeVeloHuntStatusPolls({ startup: true }); // #2403: + interrupted collects (startup only)
  void recoverWatsonLaunches(store, options.watsonChatStore, logLine, {
    ...app.locals, // + result watches, + reactions (#2774)
    acceptedQuestions: options.watsonMirrorStore, // #3938
    onChatChange: options.onWatson,
    activity: options.activityLogStore, // #3945
  });
  // #3941: Telegram button presses accepted before a hard stop are decided once, as a live press.
  app.locals.watsonPressRecovery = decideLeftoverPresses(ctx);

  // Arm the evidence drop-folder watcher (auto-import inbox). Gated on the status store being wired
  // (startServer), so createApp-only unit tests never start a filesystem poller.
  if (drops.watchEnabled && options.dropStatusStore) drops.startDropWatcher();

  // startServer's own routes (icons, TLS), then the static-asset whitelist, the JSON 404 fallback
  // and the terminal error handler, which must be last of all (#3781).
  options.registerServerRoutes?.(app);
  mountTerminalHandlers(app);

  return app;
}

import { loadDatabaseSync } from "./analysis/sqliteRuntime.js";
import { attachLiveSocket } from "./live/wsGate.js";

// AI model factories + the runtime pipeline wiring moved to composition/aiProviders.ts, and the
// threat-intel / customer-exposure provider factories to composition/enrichmentProviders.ts (#416).
// All of it is constructor-calls-over-env with no lifecycle, which is why it moved first. Re-exported
// here because scripts/{reanalyze,synthesize,deep-pass,verify-ai}.ts, the provider wiring tests and
// the settings-reload path import them from `src/server.js`.
export {
  buildProviderFrom,
  buildProvider,
  buildSynthesisProvider,
  buildSecondOpinionProvider,
  buildVelociraptorProvider,
  buildRuntimePipeline,
  DEFAULT_VELO_PROVIDER,
  DEFAULT_VELO_MODEL,
} from "./composition/aiProviders.js";
export type { ProviderParams, RuntimePipelineParams } from "./composition/aiProviders.js";
export {
  buildEnrichmentProviders,
  buildEnrichProviderDelayMap,
  buildCustomerExposureProviders,
} from "./composition/enrichmentProviders.js";
// `export ... from` re-exports without binding the names locally, and both startServer (below) and
// createApp's rebuildForPrefix still call them — so import them too.

export function startServer(casesRoot: string, port = 4773, host = "127.0.0.1", logDir?: string): void {
  // A stray promise rejection must not take a live investigation down with it. Armed here, at the
  // real-server boundary, so createApp() unit tests keep Node's fatal default (see the module).
  installUnhandledRejectionNet();
  // A synchronous exception still ends the process (see the module for why that's correct), but now
  // it logs first — so "the server crashed with no trace anywhere" stops being possible.
  installUncaughtExceptionNet();
  loadDatabaseSync();
  // Every store, client and shared runtime object this run needs. See composition/runtimeStores.ts
  // — including why each global store gets its own subdirectory beside cases/ rather than a loose
  // file next to it (Windows forbids creating files directly in a drive root).
  // Built-in HTTPS (#2285): decided — and the local CA made — before anything listens or builds a link.
  const httpsSetup = prepareHttps({
    env: process.env,
    casesRoot,
    teamMode: resolveTeamAuthConfig(process.env).enabled,
    port,
    log: logLine,
    warn: warnLine,
  });
  const scheme = httpsSetup.config.enabled ? "https" : "http";
  const rt = createRuntimeStores({ casesRoot, host, port, logDir, scheme });
  const {
    demoMode,
    store,
    teamAuth,
    writerGuard,
    logger,
    stateLock,
    operationalMetrics,
    stateStore,
    incidentTypeStore,
    kevStore,
    updateCheckStore,
    updateRepo,
    notifier,
    dashboardBaseUrl,
    velociraptorClientStore,
    hub,
    analysisRunStore,
    clockSkewStore,
    custodyStore,
    secondOpinionStore,
  } = rt;

  // Automatic state backup (#180) and periodic evidence re-verification (#231): two .unref()'d
  // maintenance timers, armed here because both objects are also handed to createApp below.
  const { backupManager, integrityMonitor } = startMaintenanceTasks({
    store,
    custodyStore,
    notifier,
    dashboardBaseUrl,
    authStore: teamAuth?.store,
  });

  // The batched Velociraptor driver's stores (#1439): a large export is imported one batch at a
  // time through the indexed appends, with one log line per batch. See composition/bulkImportSink.ts.
  const importMemoryGuard = createCaseImportMemoryGuard(stateStore);
  const bulkImportSink = buildBulkImportSink({
    stateStore,
    importMemory: importMemoryGuard,
    superTimelineStore: rt.superTimelineStore,
    taggerStore: rt.taggerStore,
    tagsStore: rt.tagsStore,
    forensicGateControlStore: rt.forensicGateControlStore,
    analysisRunStore,
    iocAttributionStore: new IocAttributionStore(store), // #4029
    // With the caseId the batch lines also land in the case's own log (#1438).
    log: (msg, caseId) => getServerLogger().info(msg, caseId ? { caseId } : undefined),
    onSuperTimeline: (caseId) => hub.broadcastTo(caseId, { type: "super_timeline_changed" }),
    onTags: (caseId) => hub.broadcastTo(caseId, { type: "tags_changed" }),
  });

  // Model providers, Presidio gate, OCR runner and the pipeline binding them. See composition/aiRuntime.ts.
  const { provider, secondOpinionProvider, ocrRunner, wiredPipeline, bindAfterSynthesis } = buildAiRuntime({
    store,
    stateStore,
    bulkImportSink,
    stateLock,
    logger,
    kevStore,
    clockSkewStore,
    incidentTypeStore,
    analysisRunStore,
    operationalMetrics,
    secondOpinionStore,
    velociraptorClientStore,
    notifier,
    dashboardBaseUrl,
    onState: (s) => hub.broadcast(s),
    onStateChanged: createStateBroadcaster({
      notify: (caseId) => hub.notifyStateChanged(caseId),
      hasSubscribers: (caseId) => hub.hasSubscribers(caseId),
    }),
  });

  // Pre-flight (#179): createApp calls onPreflightReady with runPreflightChecks; we store it
  // here and fire it after app.listen() so probes don't run before the server is ready.
  let scheduledPreflight: (() => Promise<PreflightReport>) | null = null;
  // #2408: the same hand-off for SO-CRATES startup recovery.
  let scheduledSocratesRecovery: (() => Promise<void>) | undefined;

  // The ~120-member AppOptions literal binding every store to its live-broadcast callback.
  // See composition/appWiring.ts.
  const appOptions = buildAppOptions(rt, {
    teamAuth,
    pipeline: wiredPipeline,
    provider,
    secondOpinionProvider,
    ocrRunner,
    bulkImportSink,
    backupManager,
    integrityMonitor,
    onPreflightReady: (run) => {
      scheduledPreflight = run;
    },
  });
  const app = createApp(store, {
    ...appOptions,
    importMemoryGuard,
    onSocratesRecoveryReady: (run) => {
      scheduledSocratesRecovery = run;
    },
    onPlaybookSyncReady: bindAfterSynthesis, // #3494: the playbook rebuild after synthesis
    // #3781: logo/favicons + TLS routes go in before the JSON 404 fallback, never after createApp.
    registerServerRoutes: (a) => {
      registerIconRoutes(a);
      registerTlsRoutes(a, httpsSetup);
    },
  });

  // Bind host. Defaults to 127.0.0.1 (localhost-only — the OPSEC invariant for native runs).
  // Inside a container set DFIR_HOST=0.0.0.0 so the published port is reachable; the compose
  // file maps it to 127.0.0.1 on the HOST, so the localhost-only posture is preserved end-to-end.
  // listenProxySafe outlives a reverse proxy's idle socket, so a proxied POST is never sent into a
  // socket the server is closing (#2038).
  // With built-in HTTPS on (#2285) the same app is served by an https.Server instead.
  const onListening = () => {
    const shownHost = host === "0.0.0.0" ? "127.0.0.1" : host;
    const boundTo = isLoopbackBinding(host) ? "" : ` (bound to ${host})`;
    for (const line of buildStartupBanner(`${scheme}://${shownHost}:${port}/dashboard`)) logLine(line);
    logLine(`DFIR companion on ${scheme}://${shownHost}:${port}${boundTo} (dashboard at /dashboard)`);
    // An accepted unauthenticated-remote opt-out is an assertion the server cannot verify (#2161).
    const exposure = describeUnauthenticatedExposure(host, resolveTeamAuthConfig(process.env));
    if (exposure) warnLine(exposure);
    // Name the live bootstrap guard so an operator can see it without reading the code (#945).
    if (teamAuth) {
      const bootstrap =
        teamAuth.store.countIdentities() === 0
          ? "token required (no identity exists yet)"
          : "closed (first administrator already exists)";
      logLine(`[auth] team mode — bootstrap: ${bootstrap}`);
    }
    // Pre-flight (#179): fire now that the server is listening so probes can reach the AI provider
    // and local enrichment servers. Best-effort — a failure is logged, never fatal.
    if (scheduledPreflight) {
      void scheduledPreflight()
        .then((r) => {
          if (r.disabled) {
            logLine("[preflight] checks disabled");
            return;
          }
          const status = r.anyCriticalFailed ? "CRITICAL" : r.anyFailed ? "WARN" : "OK";
          logLine(
            `[preflight] ${status} (${r.durationMs}ms) — ${r.items.map((i) => `${i.name}:${i.ok ? "ok" : "FAIL"}`).join(", ")}`,
          );
          if (r.anyCriticalFailed) {
            const failed = r.items
              .filter((i) => !i.ok && i.critical)
              .map((i) => `  ✗ ${i.name}: ${i.detail}`)
              .join("\n");
            warnLine(
              `[preflight] CRITICAL — open the dashboard → Settings → Diagnostics for details:\n${failed}`,
            );
          }
        })
        .catch((e) => warnLine(`[preflight] error: ${(e as Error).message}`));
    }
  };
  const httpsServer = httpsSetup.material
    ? listenHttps(app, port, host, httpsSetup.material, onListening)
    : undefined;
  const server = httpsServer ?? listenProxySafe(app, port, host, onListening);
  const guardConfig = {
    allowedOrigins: parseAllowedOrigins(process.env.DFIR_ALLOWED_ORIGINS),
    allowedHosts: parseAllowedHosts(process.env.DFIR_ALLOWED_HOSTS),
    allowedHostSuffixes: parseAllowedHostSuffixes(process.env.DFIR_ALLOWED_HOST_SUFFIXES),
  };
  const stopHttpsSideTasks = startHttpsSideTasks(httpsSetup, {
    server: httpsServer,
    app,
    host,
    port,
    env: process.env,
    isHostAllowed: (h) => isHostAllowed(h, guardConfig),
    log: logLine,
    warn: warnLine,
  });
  server.once("close", () => {
    stopHttpsSideTasks();
    teamAuth?.store.close();
    writerGuard?.release();
  });

  // The best-effort startup tasks that must not run until the server is up (composition/maintenanceTasks.ts).
  startPostListenTasks({
    store,
    demoMode,
    serverSets: rt.serverSetStore,
    serverClients: appOptions.serverClients ?? unavailableServerClients,
    clientInventoryFor: rt.clientInventoryFor,
    updateCheckStore,
    updateRepo,
    auditExporter: rt.auditExporter,
    // #2311: a collection running when the server stopped is marked interrupted; Resume is the analyst's.
    cloudCollectRecoverers: cloudCollectStartupRecoverers(store, logLine),
    socratesRecovery: scheduledSocratesRecovery, // #2408: an SO-CRATES run the stop interrupted is resumed
    regradeUngraded: app.locals.regradeUngraded, // #2891: rows a crash or a failed tagger left waiting
    custodyStore, // #3022: the demo-mode reseed records the demo's custody
    appOptions, // #3784: an interrupted case delete clears the state that outlived the case
  });

  // Friendly message instead of an unhandled-error stack trace when the port is taken.
  server.on("error", (err: NodeJS.ErrnoException) => {
    if (err.code === "EADDRINUSE") {
      console.error(
        `\n[DFIR] Port ${port} is already in use — a DFIR companion is probably already running.\n` +
          `       Use the existing one (${scheme}://127.0.0.1:${port}/dashboard), or stop it first:\n` +
          `       PowerShell:   Get-NetTCPConnection -LocalPort ${port} -State Listen | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force }\n` +
          `       Linux/macOS:  kill $(lsof -ti tcp:${port})    (or, Linux: fuser -k ${port}/tcp)\n`,
      );
      process.exit(1);
    }
    throw err;
  });

  attachLiveSocket(server, hub, {
    store,
    teamAuth,
    operationalMetrics,
    // #1453: the jobs chip on a fresh socket, without an HTTP read.
    jobsFor: async (caseId) => {
      await rt.jobManager.ready();
      return rt.jobManager.list(caseId);
    },
    secret: loadOrCreateInstanceSecret(store.casesRoot),
    ...guardConfig,
  });

  // A stop signal drains instead of dying mid-write — and in a container, where Node is PID 1 and
  // ignores an unhandled signal, it is what makes `docker stop` stop at all (#2142).
  installGracefulShutdown({
    server,
    stopTransports: async () => {
      app.locals.captureAnalysis?.dispose();
      app.locals.veloTempArtifactSweep?.stop();
      app.locals.watsonReactor?.stop();
      app.locals.watsonFlowWatcher?.stop();
      app.locals.watsonMirror?.stop();
      await app.locals.telegramPoller?.stop();
      await app.locals.slackSocketMode?.stop();
    },
    closeLogger: async () => {
      // The dashboard's Logging toggle can swap the server logger at runtime; close both.
      const current = getServerLogger();
      await current.close();
      if (current !== logger) await logger.close();
    },
    log: (m) => getServerLogger().info(m),
  });
}

// Entry point when run directly. Load companion/.env so users can keep config
// (AI provider/model/key, cases root) in a file instead of typing env vars.
// Matches three entries: the tsx dev entry (`server.ts`), the compiled production entry
// (`dist/server.js`, Docker image), and the single-executable bundle (`process.execPath`
// ends in `.exe`/the SEA binary). All three boot the server.
const entryPath = process.argv[1] ?? "";
const seaRuntime = isSeaRuntime();
if (seaRuntime || entryPath.endsWith("server.ts") || entryPath.endsWith("server.js")) {
  // In SEA mode anchor the package dir to the EXE's folder so .env / cases / public live
  // next to the binary. In dev/Docker mode keep the original behaviour (resolve against
  // this module's location → companion/).
  const companionDir = seaRuntime
    ? dirname(process.execPath) + "/"
    : fileURLToPath(new URL("../", import.meta.url)); // .../companion/
  // Resolve the .env via the shared resolver so the dashboard's POST /settings/env writes back to
  // the SAME file we load here (DFIR_ENV_FILE → per-user %LOCALAPPDATA% seed → EXE-adjacent → cwd).
  const envFile = resolveEnvFilePath();
  loadDotenv({ path: envFile, quiet: true });
  // Tighten an existing .env written before saves were owner-only, even if Settings is never saved (#3856).
  restrictToOwner(envFile);
  logLine(`[DFIR] env file: ${envFile}`);
  // Expand a leading "~" to the user's home directory. dotenv does NOT do this
  // expansion, so DFIR_CASES_ROOT=~/Documents/cases would otherwise create a
  // literal "~/Documents" folder beside the companion package instead of using
  // $HOME/Documents. See src/storage/expandHome.ts.
  const raw = expandHome(process.env.DFIR_CASES_ROOT ?? "cases");
  // Anchor a relative cases root to the companion package directory, so the SAME
  // physical folder is used no matter which directory the server is launched from.
  // (Otherwise "./cases" resolves against cwd and you can end up with two folders.)
  const casesRoot = isAbsolute(raw) ? raw : resolve(companionDir, raw);
  logLine(`[DFIR] cases root: ${casesRoot}`);

  // Port can be overridden via DFIR_PORT (1-65535). Invalid → fall back to default
  // with a warning so a typo doesn't silently bind the wrong port.
  const DEFAULT_PORT = 4773;
  const rawPort = process.env.DFIR_PORT;
  let port = DEFAULT_PORT;
  if (rawPort !== undefined && rawPort !== "") {
    const parsed = Number(rawPort);
    if (Number.isInteger(parsed) && parsed >= 1 && parsed <= 65535) {
      port = parsed;
    } else {
      warnLine(`[DFIR] ignoring invalid DFIR_PORT="${rawPort}" — using default ${DEFAULT_PORT}.`);
    }
  }

  // Bind host. Default 127.0.0.1 keeps the server localhost-only for native runs. The Docker
  // image sets DFIR_HOST=0.0.0.0 so the container's published port works; compose maps that
  // port to 127.0.0.1 on the host, so it never listens on the host's public interfaces.
  const host = process.env.DFIR_HOST && process.env.DFIR_HOST !== "" ? process.env.DFIR_HOST : "127.0.0.1";

  // Optional override for the GLOBAL session-log directory (per-case logs always live in the
  // case dir). Relative paths anchor to companion/ like DFIR_CASES_ROOT; unset → logs/ beside
  // the cases root.
  // Expand before the isAbsolute test, not after: "~/logs" is not absolute, so testing the raw
  // value sends it down the relative branch and only resolve()'s absolute-second-argument rule
  // saves it. Same reason as the cases root above — dotenv does not expand "~".
  const rawLogDir = process.env.DFIR_LOG_DIR?.trim() ? expandHome(process.env.DFIR_LOG_DIR) : undefined;
  const logDir = rawLogDir
    ? isAbsolute(rawLogDir)
      ? rawLogDir
      : resolve(companionDir, rawLogDir)
    : undefined;

  startServer(casesRoot, port, host, logDir);
}
