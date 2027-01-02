/**
 * Every store, client and shared runtime object a real server run needs, constructed once from the
 * cases root. Lifted out of startServer by #416.
 *
 * This is the boring half of startup, and it is boring on purpose: ~60 `new XStore(store)` lines
 * with no branching. What is NOT boring, and is why they are gathered here rather than left inline,
 * is WHERE each global one is rooted. A store that belongs to no single case lives in its own
 * subdirectory beside `cases/` — never as a loose file next to it — because when DFIR_CASES_ROOT is
 * a drive-root child (`C:\cases`) the sibling is `C:\`, and Windows forbids creating files
 * directly in a drive root. A subdirectory is always creatable and always writable. Each such store
 * carries that reasoning at its line.
 *
 * `createApp` never calls this. It takes everything as `AppOptions`, which is what lets ~6,800 tests
 * build an app with three stores wired and the rest absent.
 */
import { join, dirname, isAbsolute, resolve } from "node:path";
import { hostname } from "node:os";
import { CaseStore } from "../storage/caseStore.js";
import { StateStore as StateStoreImpl } from "../analysis/stateStore.js";
import { ReportWriter as ReportWriterImpl } from "../reports/reportWriter.js";
import { StateLock } from "../analysis/stateLock.js";
import { OperationalMetricsStore } from "../analysis/operationalMetrics.js";
import { startOperationalCapacityMonitor } from "../analysis/operationalCapacity.js";
import { LoggerImpl, normalizeLogLevel } from "../logging/logger.js";
import { createRotatingDebugLog, parseDebugLogMaxMb } from "../logging/debugLogSink.js";
import { announceDamagedCopies } from "./damagedCopyNotice.js";
import { logLine, setServerLogger } from "../logging/serverLogger.js";
import { createTeamAuthRuntime } from "../auth/authFactory.js";
import { assertSlashCommandSecretLengths } from "../analysis/slashCommandAuth.js";
import { TemplateStore } from "../analysis/templateStore.js";
import { IncidentTypeStore } from "../analysis/incidentTypeStore.js";
import { CollectionPlanStore } from "../analysis/collectionPlanStore.js";
import { HostScopeStore } from "../analysis/hostScopeStore.js";
import { EvidenceAttestationStore } from "../analysis/evidenceAttestationStore.js";
import { HuntRequirementStore } from "../analysis/huntRequirementStore.js";
import { StaticReportAttestationStore } from "../analysis/staticReportAttestationStore.js";
import { AttributionAssertionStore } from "../analysis/attributionAssertionStore.js";
import { CollectionGenerationStore } from "../analysis/collectionGenerationStore.js";
import { MobileBackupGenerationStore } from "../analysis/mobileBackupGenerationStore.js";
import { ArtifactBundleStore } from "../analysis/artifactBundleStore.js";
import { ReportTemplateStore } from "../reports/reportTemplateStore.js";
import { ReportTemplateControlStore } from "../reports/reportTemplateControl.js";
import { DashboardViewStore } from "../analysis/dashboardViewStore.js";
import { TaggerStore } from "../analysis/taggerStore.js";
import { IocWhitelistStore } from "../analysis/iocWhitelistStore.js";
import { ImporterStore } from "../analysis/importerStore.js";
import { NsrlStore, ingestNsrlFiles, splitNsrlPaths } from "../analysis/nsrlStore.js";
import { NsrlDb, loadNsrlDbPath } from "../analysis/nsrlDb.js";
import { CustomToolStore } from "../integrations/tools/customToolStore.js";
import { McpServerStore } from "../integrations/mcp/mcpServerStore.js";
import { KevStore } from "../analysis/kevStore.js";
import { UpdateCheckStore } from "../analysis/updateCheckStore.js";
import { ServerSetStore } from "../integrations/serverSets/serverSetStore.js";
import { serverSetStoreDir } from "../integrations/serverSets/storePath.js";
import { CloudAccountVault } from "../integrations/cloudAccounts/cloudAccountVault.js";
import type { CloudCollectProviders } from "../integrations/cloudCollect/collectTypes.js";
import { createAwsCollectProvider } from "../integrations/cloudCollect/aws/awsCollectProvider.js";
import { gcpCollectProvider } from "../integrations/cloudCollectGcp/gcpCollectProvider.js";
import { microsoftCollectProvider } from "../integrations/cloudCollectMicrosoft/microsoftProvider.js";
import { microsoftWire } from "../integrations/cloudCollectMicrosoft/microsoftWire.js";
import { cloudTransportFromEnv } from "./cloudTransportEnv.js";
import { cloudAccountStoreDir } from "../integrations/cloudAccounts/storePath.js";
import {
  parseQueryBudget,
  QueryUsageStore,
  queryUsageFile,
} from "../integrations/cloudCollect/collectBudget.js";
import { VaultKeyFile, defaultVaultKeyPath } from "../integrations/cloudAccounts/vaultKeyFile.js";
import { registerCollectorEndpoints } from "./collectorEndpoints.js";
import { deriveServerSetKey } from "../integrations/serverSets/secretBox.js";
import { DEFAULT_UPDATE_REPO } from "../analysis/updateCheck.js";
import { getAppVersion } from "../version.js";
import { NotificationConfigStore } from "../analysis/notificationStore.js";
import { SlashCommandChannelStore } from "../analysis/slashCommandStore.js";
import { WatsonMirrorStore } from "../integrations/telegram/watsonMirrorStore.js";
import { createNotifier } from "../integrations/notify/notifyDispatch.js";
import { sharedTelegramLimiters } from "../analysis/notify/telegramRateLimiter.js";
import { AuditExportStore } from "../analysis/auditExportStore.js";
import { AuditCursorStore } from "../analysis/auditExportCursor.js";
import { createAuditExporter } from "../integrations/audit/auditExporter.js";
import { syslogSend } from "../integrations/audit/syslogTransport.js";
import { createAuditHttpFetch } from "../integrations/audit/auditSend.js";
import { nodeSmtpConnect } from "../integrations/notify/smtpClient.js";
import { tlsConnectFor, tlsFetchFor } from "./tlsFetch.js";
import { createGuardedFetch } from "../routes/outboundGuardedFetch.js";
import { caseOpenState } from "../routes/caseOpenState.js";
import { VeloHuntStore } from "../analysis/veloHuntStore.js";
import { loadHuntReportData } from "../analysis/huntReportLoad.js";
import { wireHuntGrading } from "./huntGrading.js";
import { huntComparisonSource, huntPendingSource } from "./huntBaselineGrades.js";
import { caseRoleHolders, huntPeerCaseIds } from "./huntPeerCases.js";
import { ClientProfileStore } from "../analysis/clientProfileStore.js";
import { HuntClientLinkStore } from "../analysis/huntClientLink.js";
import { HuntOutcomeStore } from "../analysis/huntOutcomeStore.js";
import { HuntRunSnapshotStore } from "../analysis/huntRunSnapshotStore.js";
import { VeloMonitorStore } from "../analysis/veloMonitorStore.js";
import { PushTokenStore } from "../analysis/pushTokenStore.js";
import {
  caseFleetInventory,
  fleetInventoryDir,
  setInventories,
} from "../analysis/velociraptorClientStore.js";
import { LiveHub } from "../live/hub.js";
import { JobManager } from "../analysis/jobManager.js";
import { JobLedgerStore } from "../analysis/jobLedgerStore.js";
import { ReportMetaStore } from "../reports/reportMeta.js";
import { ReportVersionStore } from "../reports/reportVersionStore.js";
import { AnalysisRunStore } from "../analysis/analysisRunStore.js";
import { ActivityLogStore } from "../analysis/activityLog.js";
import { CommentsStore } from "../analysis/comments.js";
import { TagsStore } from "../analysis/tags.js";
import { PinnedFindingsStore } from "../analysis/pinnedFindings.js";
import { FindingWorkflowStore } from "../analysis/findingWorkflow.js";
import { FindingOutcomeStore } from "../analysis/findingOutcome.js";
import { FindingSeverityRestoreStore } from "../analysis/findingSeverityRestore.js";
import { RemediationStore } from "../analysis/remediationBoundary.js";
import { ServedLocationStore } from "../analysis/servedLocation.js";
import { SensitiveLocationStore } from "../analysis/sensitiveLocation.js";
import { NotebookStore } from "../analysis/notebookStore.js";
import { WatsonChatStore } from "../analysis/ai/watson/chatStore.js";
import { HypothesisStore } from "../analysis/hypothesisStore.js";
import { LearnedPatternStore } from "../analysis/learnedPatternStore.js";
import { SourceTrustStore } from "../analysis/sourceTrustStore.js";
import { DwellWindowStore } from "../analysis/dwellWindowStore.js";
import { ClockSkewStore } from "../analysis/clockSkewStore.js";
import { superTimelineCap } from "../analysis/superTimelineCap.js";
import { SuperTimelineStore } from "../analysis/superTimelineStore.js";
import { AuthObservationStore } from "../analysis/authObservationStore.js";
import { CloudRecordStore } from "../analysis/cloudRecordStore.js";
import { configureSigmaRules } from "./sigmaRules.js";
import { configureRulePack } from "./rulePack.js";
import { StarredReportStore } from "../analysis/starredReportStore.js";
import { ForensicGateControlStore } from "../analysis/forensicGateControl.js";
import { CustodyStore } from "../analysis/custody.js";
import { ConfidenceControlStore } from "../analysis/confidenceControl.js";
import { ComplianceControlStore } from "../analysis/complianceControl.js";
import { PlaybookStore } from "../analysis/playbookStore.js";
import { PlaybookHuntStore } from "../analysis/playbookHuntStore.js";
import { PlaybookControlStore } from "../analysis/playbookControl.js";
import { FindingTaskStore } from "../analysis/findingTaskStore.js";
import { AssetOverridesStore } from "../analysis/assetOverrides.js";
import { HostDuplicateDismissalStore } from "../analysis/hostDuplicateDismissals.js";
import { IocAliasStore } from "../analysis/iocAlias.js";
import { SynthMetaStore } from "../analysis/synthMeta.js";
import { AiCostStore } from "../analysis/aiCost.js";
import { CorrelationProfileStore } from "../analysis/correlationProfile.js";
import { SecondOpinionStore } from "../analysis/secondOpinionStore.js";
import { ImportMetaStore } from "../analysis/importMeta.js";
import { DropStatusStore } from "../analysis/dropStatus.js";
import { ImportUndoStore, undoMaxBytesFromEnv } from "../analysis/importUndo.js";
import { NotionExportStore } from "../integrations/notion/notionExportStore.js";
import { ClickUpExportStore } from "../integrations/clickup/clickupExportStore.js";
import { IrisExportStore } from "../integrations/iris/irisExportStore.js";
import { LateralPathDismissStore } from "../analysis/lateralPathDismiss.js";
import { ScopeStore } from "../analysis/scope.js";
import { loadHostScopeLedger } from "../analysis/hostScopeLoad.js";
import { withContainment } from "../analysis/containmentLoad.js";
import { ContainmentStore } from "../analysis/containmentStore.js";
import { loadReportDataLeaving } from "../analysis/dataLeavingLoad.js";
import { FalsePositiveStore } from "../analysis/falsePositive.js";
import { CustomerExposureStore } from "../analysis/customerExposure.js";
import { loadOrCreateInstanceSecret } from "../analysis/instanceSecret.js";

export interface RuntimeStoresParams {
  casesRoot: string;
  /** Host and port only shape the dashboard deep-link and the writer-guard lock record. */
  host: string;
  port: number;
  /** Override for the GLOBAL session-log directory; per-case logs always live in the case dir. */
  logDir?: string;
  /** "https" when the built-in HTTPS listener is on (#2285) — shapes the guessed links only. */
  scheme?: "http" | "https";
}

export function createRuntimeStores({ casesRoot, host, port, logDir, scheme = "http" }: RuntimeStoresParams) {
  const demoMode = process.env.DFIR_DEMO_MODE === "true" || process.env.DFIR_DEMO_MODE === "1";
  const store = new CaseStore(casesRoot);
  const { teamAuth, writerGuard } = createTeamAuthRuntime(casesRoot, host, port, process.env, scheme);
  // The war-room bot's shared secrets are read per request from process.env and are neither
  // writable nor reloadable from the dashboard, so startup is the one place a short value can be
  // refused before it guards a public route (#944).
  assertSlashCommandSecretLengths(process.env);
  if (writerGuard) process.once("exit", () => writerGuard.release());
  // File-backed global and per-case session logs retain the investigation audit trail.
  // Timestamp punctuation is stripped for Windows-compatible filenames.
  const sessionStamp = new Date().toISOString().replace(/[:.]/g, "-");
  const globalLogDir = logDir ?? join(dirname(casesRoot), "logs");
  // The always-on debug log (#1735) keeps every level, capped, in the GLOBAL log dir only — never
  // under a case folder. Read once at startup; 0 turns it off.
  const debugLogMaxMb = parseDebugLogMaxMb(process.env.DFIR_DEBUG_LOG_MAX_MB);
  const debugLog = createRotatingDebugLog({ dir: globalLogDir, maxBytes: debugLogMaxMb * 1024 * 1024 });
  const logger = new LoggerImpl({
    level: normalizeLogLevel(process.env.DFIR_LOG_LEVEL),
    sessionLogPath: join(globalLogDir, `session-${sessionStamp}.log`),
    caseLogPath: (caseId) => join(store.caseDir(caseId), "logs", `session-${sessionStamp}.log`),
    debugLog,
  });
  setServerLogger(logger);
  logLine(`[DFIR] session log: ${join(globalLogDir, `session-${sessionStamp}.log`)}`);
  logLine(
    debugLog
      ? `[DFIR] debug log: ${debugLog.files().current} (all levels, capped at ${debugLogMaxMb} MB)`
      : "[DFIR] debug log: off (DFIR_DEBUG_LOG_MAX_MB=0)",
  );
  const stateLock = new StateLock();
  const operationalMetrics = new OperationalMetricsStore(
    join(dirname(casesRoot), "diagnostics", "operational-metrics.json"),
    {
      enabled: !/^(?:0|false|off)$/i.test(process.env.DFIR_LOCAL_TELEMETRY ?? ""),
      onError: (error) => logLine(`[metrics] ${error.message}`),
    },
  );
  const stateStore = new StateStoreImpl(store, undefined, { operationalMetrics });
  startOperationalCapacityMonitor(store, stateStore, operationalMetrics, (error) =>
    logLine(`[capacity] ${error.message}`),
  );
  const templateStore = new TemplateStore(join(dirname(casesRoot), "templates"));
  // Incident-type auto-playbooks (#236): the built-in library ships in companion/data/incident-types/;
  // this dir holds analyst-authored custom types (same drive-root-safe rationale as templates/bundles).
  const incidentTypeStore = new IncidentTypeStore(store, join(dirname(casesRoot), "incident-types"));
  // Collection plan (#347): per-case only — the plan is derived from the timeline, so nothing global.
  const collectionPlanStore = new CollectionPlanStore(store);
  // Host scope ledger: per-case decisions only — the ledger is derived on read, so nothing global.
  const hostScopeStore = new HostScopeStore(store);
  // Analyst-attested EvidenceClass coverage (#1111): per-case only, same shape as hostScopeStore.
  const evidenceAttestationStore = new EvidenceAttestationStore(store);
  // Durable collection-generation ledger (#1108): per-case only, same shape again.
  const collectionGenerationStore = new CollectionGenerationStore(store);
  // Examiner-attested mobile-backup-pairing ledger (#1132): per-case only, same shape again.
  const mobileBackupGenerationStore = new MobileBackupGenerationStore(store);
  // Decision-linked hunt/collection requirements (#933 item 17): per-case only, same shape again.
  const huntRequirementStore = new HuntRequirementStore(store);
  const attributionAssertionStore = new AttributionAssertionStore(store);
  // Analyst-attested static-report → host bindings (#1316): per-case only, same shape again.
  const staticReportAttestationStore = new StaticReportAttestationStore(store);
  const artifactBundleStore = new ArtifactBundleStore(join(dirname(casesRoot), "bundles"));
  // Report templates are GLOBAL like case templates/bundles — a dedicated subdir beside cases/.
  const reportTemplateStore = new ReportTemplateStore(join(dirname(casesRoot), "report-templates"));
  // Dashboard view presets (#142) — GLOBAL like report templates, its own subdir beside cases/.
  const dashboardViewStore = new DashboardViewStore(join(dirname(casesRoot), "dashboard-views"));
  // Content-based event tagger: dashboard-edited rules persist here; the bundled data/tags.yaml is
  // the fallback default (resolved inside TaggerStore), and TAGGER_RULES_FILE overrides both.
  // An installed detection-rule pack (#2349) sits between the edited copy and the bundled default.
  const rulePackStore = configureRulePack(dirname(casesRoot), getAppVersion());
  const taggerStore = new TaggerStore(join(dirname(casesRoot), "tagger", "tags.yaml"), undefined, {
    pack: rulePackStore,
    appVersion: getAppVersion(),
  });
  // Import-time Sigma rules (#2204): installed releases and the analyst's overrides live under the
  // server data folder, next to the tagger's; the grader reads the active release from here.
  const sigmaRules = configureSigmaRules(dirname(casesRoot));
  // A dedicated subdir (mirrors bundles/templates) rather than a loose file beside cases/, because
  // when DFIR_CASES_ROOT is a drive root child (e.g. C:\cases) the sibling is C:\ — and Windows
  // forbids creating files directly in a drive root. A subdir is always creatable + writable.
  const iocWhitelistStore = new IocWhitelistStore(
    join(dirname(casesRoot), "whitelist", "ioc-whitelist.json"),
    { onDamaged: (message) => logLine(`[whitelist] ${message}`) },
  );
  // User-authored declarative importers (#: external plugin layer) — its own subdir beside cases/
  // (same drive-root rationale as the whitelist). Each *.json is one importer spec. The folder is
  // overridable with DFIR_IMPORTERS_DIR (absolute used as-is; relative anchors to the cases-root
  // parent, where the default importers/ lives); unset → importers/ beside the cases root.
  const rawImportersDir = process.env.DFIR_IMPORTERS_DIR;
  const importersDir =
    rawImportersDir && rawImportersDir.trim() !== ""
      ? isAbsolute(rawImportersDir)
        ? rawImportersDir
        : resolve(dirname(casesRoot), rawImportersDir)
      : join(dirname(casesRoot), "importers");
  const importerStore = new ImporterStore(importersDir);
  // NSRL known-good hash set (#63) — its own subdir next to cases/ (same drive-root rationale as the
  // whitelist). Optionally pre-loaded at startup from file(s) named in DFIR_NSRL_FILE (; separated):
  // an NSRLFile.txt RDS export, a hashdeep CSV, or a plain hash-per-line list. Ingest is idempotent.
  const nsrlStore = new NsrlStore(join(dirname(casesRoot), "nsrl", "known-hashes.txt"));
  // Custom external tools (#211) — a global JSON store in its own subdir beside cases/ (drive-root-safe).
  const customToolStore = new CustomToolStore(join(dirname(casesRoot), "tools", "custom-tools.json"));
  // MCP policy (#296) — global and shared across cases, beside the custom-tool list for the same
  // reason: a variable-length list belongs in a JSON store, not fixed .env keys.
  const mcpServerStore = new McpServerStore(join(dirname(casesRoot), "tools", "mcp-servers.json"));
  const nsrlFiles = splitNsrlPaths(process.env.DFIR_NSRL_FILE);
  if (nsrlFiles.length > 0) {
    // Fire-and-forget (startServer is sync): ingest in the background via the same helper the
    // Settings → NSRL "Load from file" route uses. The set is opt-in and the auto-apply sweep loads
    // it fresh, so a late finish just means later imports pick it up.
    void ingestNsrlFiles(nsrlStore, nsrlFiles).then((results) => {
      for (const r of results) {
        logLine(
          r.error
            ? `[nsrl] could not load ${r.file}: ${r.error}`
            : `[nsrl] loaded ${r.file} — +${r.added} new (${r.total} total known-good hashes)`,
        );
      }
    });
  }
  // NSRL RDS SQLite backend (#63): the full ~160 GB set queried on demand. Path from DFIR_NSRL_DB
  // (env-managed → UI connect is read-only) or, when that's unset, the UI-set path persisted in
  // nsrl/db-path.txt. Opened read-only; a bad/missing DB logs and is skipped (the flat store still works).
  const nsrlDbConfigFile = join(dirname(casesRoot), "nsrl", "db-path.txt");
  const nsrlDbEnv = (process.env.DFIR_NSRL_DB ?? "").trim();
  const nsrlDbEnvManaged = nsrlDbEnv.length > 0;
  const resolvedNsrlDbPath = nsrlDbEnv || loadNsrlDbPath(nsrlDbConfigFile);
  let nsrlDb: NsrlDb | undefined;
  if (resolvedNsrlDbPath) {
    try {
      nsrlDb = NsrlDb.open(resolvedNsrlDbPath);
      logLine(
        `[nsrl] connected RDS DB ${resolvedNsrlDbPath} — table ${nsrlDb.table}, columns ${nsrlDb.columns.join("/")}`,
      );
    } catch (err) {
      logLine(`[nsrl] could not open RDS DB ${resolvedNsrlDbPath}: ${(err as Error).message}`);
    }
  }
  // CISA KEV catalog (issue #99) — global, shared across cases, own subdir beside cases/ (same
  // drive-root rationale as the whitelist/nsrl). No env pre-load: analysts fetch/import it via
  // Settings → KEV. The pipeline lazy-loads it so an import during a session is picked up.
  const kevStore = new KevStore(join(dirname(casesRoot), "kev", "catalog.json"), {
    onDamaged: (message) => logLine(`[kev] ${message}`),
  });
  const updateCheckStore = new UpdateCheckStore(join(dirname(casesRoot), "updates", "update-check.json"));
  // Server sets: named IRIS/Timesketch/Velociraptor bundles; secrets sealed with a key derived from the instance secret.
  const serverSetStore = new ServerSetStore(
    serverSetStoreDir(casesRoot),
    deriveServerSetKey(loadOrCreateInstanceSecret(casesRoot)),
  );
  registerCollectorEndpoints(serverSetStore);
  // Cloud accounts (#2307): sealed with a key FILE outside the data folder, read lazily — nothing
  // is created here; the key is made on first use.
  const cloudAccountVault = new CloudAccountVault(
    cloudAccountStoreDir(casesRoot),
    new VaultKeyFile(defaultVaultKeyPath(process.env), logLine),
  );
  // Live cloud collection providers (#2311). None ships yet: #2313 (AWS), #2314 (GCP) and #2315
  // (Microsoft) each add one here, and the Collect cloud logs panel lists only what is present.
  const cloudCollectProviders: CloudCollectProviders = {};
  cloudCollectProviders.aws = createAwsCollectProvider({ transport: () => cloudTransportFromEnv() });
  // #2314: GCP audit logs, Logging API or a checked GCS sink; one transport per collection run.
  cloudCollectProviders.gcp = gcpCollectProvider({ transport: () => cloudTransportFromEnv() });
  // #2315: Microsoft 365 audit (Graph AuditLogQuery), Entra and Azure Activity, over the cloud transport.
  cloudCollectProviders.microsoft = microsoftCollectProvider({
    wire: (account) => microsoftWire(account, cloudTransportFromEnv()),
  });
  // #2312: the shared-quota usage count, per tenant, beside the cases root (never in a case).
  const cloudQueryUsage = new QueryUsageStore(queryUsageFile(casesRoot));
  const cloudQueryBudget = parseQueryBudget(process.env.DFIR_CLOUD_M365_QUERY_BUDGET);
  const appVersion = getAppVersion();
  const updateRepo = (() => {
    const envRepo = process.env.DFIR_UPDATE_REPO;
    return envRepo && /^[\w.-]+\/[\w.-]+$/.test(envRepo) ? envRepo : DEFAULT_UPDATE_REPO;
  })();
  // Notifications (issue #58): a global channel store (own subdir, Windows drive-root-safe) + a
  // notifier wired with a TLS-aware fetch (Slack/Teams webhooks, honoring DFIR_NOTIFY_CA/_INSECURE
  // for self-hosted Mattermost) and the built-in SMTP transport for email channels.
  const notificationStore = new NotificationConfigStore(
    join(dirname(casesRoot), "notifications", "config.json"),
  );
  // Per-channel case bindings for the war-room slash-command bot (#235) — a global file beside the
  // notification config (a channel-level concern, not per-case).
  const slashCommandChannelStore = new SlashCommandChannelStore(
    join(dirname(casesRoot), "notifications", "slash-command-bindings.json"),
  );
  // #2647: the Telegram mirror's per-chat state, beside the bindings — never under cases/.
  const watsonMirrorStore = new WatsonMirrorStore(
    join(dirname(casesRoot), "notifications", "watson-mirror.json"),
  );
  const notifier = createNotifier({
    store: notificationStore,
    fetchFn: tlsFetchFor("NOTIFY") ?? fetch,
    // Incoming-webhook channels go through the pinned outbound guard (#2146): LAN and loopback
    // allowed, cloud-metadata and link-local refused for the URL and every address it resolves to,
    // redirects refused. DFIR_NOTIFY_CA/_INSECURE ride on the guard's ONE pinned Agent as connect
    // options — tlsFetchFor's fetch would replace that Agent and send unpinned.
    webhookFetch: createGuardedFetch({ policy: "lan", maxRedirects: 0, tls: tlsConnectFor("NOTIFY") }),
    smtpConnect: nodeSmtpConnect,
    // Telegram channels with no token of their own borrow the war-room bot's, and every telegram
    // channel reaches Telegram the way the war-room bot does. Thunks, so both are read per send
    // rather than frozen here at startup.
    telegramBotToken: () => process.env.DFIR_TELEGRAM_BOT_TOKEN,
    telegramApiBase: () => process.env.DFIR_TELEGRAM_API_BASE,
    // #2711: alerts share each bot's budget with command replies and the Watson mirror, and go first.
    telegramLimiters: sharedTelegramLimiters,
    log: (m) => logLine(m),
  });
  // Deep-link notifications back to the dashboard. Override the host/port guess with DFIR_PUBLIC_URL.
  const dashboardBaseUrl = (process.env.DFIR_PUBLIC_URL || `${scheme}://${host}:${port}`).replace(/\/+$/, "");
  const veloHuntStore = new VeloHuntStore(store);
  const huntOutcomeStore = new HuntOutcomeStore(store); // #157 hunting feedback loop ledger
  const huntRunSnapshotStore = new HuntRunSnapshotStore(store); // #80 run-to-run hunt diffing
  // Live Velociraptor CLIENT_EVENT monitors + generic push ingest (#84). The monitor store persists
  // each poller's cursor (resumed on restart); the push token store holds per-case secrets, and
  // DFIR_PUSH_TOKEN is the global one. Push is OFF until a token is configured (see pushAuth.ts).
  const veloMonitorStore = new VeloMonitorStore(store);
  const pushTokenStore = new PushTokenStore(store);
  const pushToken = process.env.DFIR_PUSH_TOKEN?.trim() || undefined;
  const veloMonitorPollSeconds = Number(process.env.DFIR_VELO_MONITOR_POLL_S) || 30;
  // The persisted Velociraptor client inventory (host ↔ client_id map, #70), one file per server set,
  // in its own subdir beside cases/ (Windows drive-root-safe, like bundles/nsrl). Host resolution
  // reads it per case through the case's set.
  const clientInventoryFor = setInventories(fleetInventoryDir(casesRoot));
  const velociraptorClientStore = caseFleetInventory(
    (id) => serverSetStore.caseSetId(id),
    clientInventoryFor,
  );
  // #2670: client profiles live beside cases/ (a client outlives every hunt case); hunt grading runs
  // at the import seam (inventory + grouped rare/new/policy entries).
  const clientProfileStore = new ClientProfileStore(join(dirname(casesRoot), "client-profiles"));
  const huntClientLinkStore = new HuntClientLinkStore(store);
  const huntBaselineDeps = {
    links: huntClientLinkStore,
    profiles: clientProfileStore,
    huntJobs: (id: string) => veloHuntStore.list(id),
    // Only cases every reader of the hunt case could open feed its persisted output (#2670).
    peerCaseIds: huntPeerCaseIds({
      listCases: () => store.listCases(),
      ...(teamAuth ? { roleHolders: caseRoleHolders(teamAuth.store) } : {}),
    }),
    serverSetId: (id: string) => serverSetStore.caseSetId(id),
  };
  const huntGrading = wireHuntGrading({
    store,
    stateStore,
    incidentTypeStore,
    veloHuntStore,
    serverSetId: (id) => serverSetStore.caseSetId(id),
    baseline: huntBaselineDeps,
  });
  const huntInventoryStore = huntGrading.inventoryStore;
  const hub = new LiveHub(casesRoot); // #1866: closes a deleted case's sockets
  // Late subscribers to "a case's jobs changed" (#2406: the AI status idle gate), wired by appWiring.
  const jobChangeListeners = new Set<(caseId: string) => void>();
  const jobManager = new JobManager({
    onJob: (caseId) => {
      // The push carries the list (#1453); `jobManager` is assigned by the time any job emits.
      if (caseId) hub.broadcastJobs(caseId, jobManager.list(caseId));
      if (caseId) for (const listener of jobChangeListeners) listener(caseId);
    },
    onError: (error) => logLine(`[jobs] durable ledger error: ${error.message}`),
    ledger: new JobLedgerStore(store),
    max: Number(process.env.DFIR_JOBS_MAX) || undefined,
    globalConcurrency: Number(process.env.DFIR_JOBS_CONCURRENCY) || undefined,
    perCaseConcurrency: Number(process.env.DFIR_JOBS_PER_CASE) || undefined,
  });
  const reportMetaStore = new ReportMetaStore(store);
  const reportVersionStore = new ReportVersionStore(store); // #77 report versioning (diff & rollback)
  const analysisRunStore = new AnalysisRunStore(store, { appVersion });
  const reportTemplateControlStore = new ReportTemplateControlStore(store);
  const activityLogStore = new ActivityLogStore(store);
  announceDamagedCopies(casesRoot, activityLogStore);
  // SIEM audit export (#929): destinations and delivery positions in their own subdir beside
  // `cases/`, for the same reason the notification config is there — a Splunk collector or an
  // Elasticsearch cluster is environment-level infrastructure shared across investigations, and the
  // subdir keeps the files creatable when DFIR_CASES_ROOT is a drive-root child on Windows.
  const auditExportStore = new AuditExportStore(join(dirname(casesRoot), "audit-export", "config.json"));
  const auditExportCursors = new AuditCursorStore(join(dirname(casesRoot), "audit-export", "cursors.json"));
  const auditExporter = createAuditExporter({
    store: auditExportStore,
    cursors: auditExportCursors,
    activity: activityLogStore,
    listCaseIds: async () => (await store.listCases()).map((c) => c.caseId),
    transport: {
      // Destinations are arbitrary operator-named hosts known only at send time, exactly like the
      // notification webhooks — so DFIR_AUDIT_CA / DFIR_AUDIT_INSECURE are scoped the same way and
      // fail closed against the non-loopback TLS-MITM guard (see tlsFetch.ts). Splunk/Elastic go
      // through the pinned outbound guard (#2147): LAN and loopback allowed, cloud-metadata and
      // link-local refused for the URL and every resolved address, redirects refused. The TLS
      // options ride on the guard's ONE pinned Agent — tlsFetchFor's fetch would replace it.
      fetchFn: createAuditHttpFetch({ tls: tlsConnectFor("AUDIT") }),
      // Resolves, checks and sends to the checked address under the same rule.
      syslogSend,
      hostname: hostname(),
    },
    log: (m) => logLine(m),
  });
  const commentsStore = new CommentsStore(store);
  const pinnedFindingsStore = new PinnedFindingsStore(
    store,
    Number(process.env.DFIR_MAX_PINNED_FINDINGS) || undefined,
  );
  const findingWorkflowStore = new FindingWorkflowStore(store);
  const findingOutcomeStore = new FindingOutcomeStore(store);
  const findingSeverityRestoreStore = new FindingSeverityRestoreStore(store); // #1973
  const remediationStore = new RemediationStore(store);
  const servedLocationStore = new ServedLocationStore(store);
  const sensitiveLocationStore = new SensitiveLocationStore(store);
  const notebookStore = new NotebookStore(store);
  // ONE Watson chat store for the whole server: rounds, proposals and case-event notes all write through it.
  const watsonChatStore = new WatsonChatStore(store);
  const hypothesisStore = new HypothesisStore(store);
  const learnedPatternStore = new LearnedPatternStore(store);
  const sourceTrustStore = new SourceTrustStore(store);
  const dwellWindowStore = new DwellWindowStore(store);
  const clockSkewStore = new ClockSkewStore(store); // #228 per-host clock offsets + alignment toggle
  const superTimelineStore = new SuperTimelineStore(store, superTimelineCap(), operationalMetrics);
  const tagsStore = new TagsStore(store, superTimelineStore); // #958 analyst event tags exempt raw rows from the cap
  const authObservationStore = new AuthObservationStore(
    store,
    Number(process.env.DFIR_SPRAY_OBSERVATION_RETENTION_HOURS) || undefined,
    operationalMetrics,
  ); // #1104 cross-upload password-spray detection
  const cloudRecordStore = new CloudRecordStore(store); // #2301 cloud-record dedup + provenance relation
  const starredReportStore = new StarredReportStore(store);
  const forensicGateControlStore = new ForensicGateControlStore(store);
  const custodyStore = new CustodyStore(store);
  const confidenceControlStore = new ConfidenceControlStore(store);
  const complianceControlStore = new ComplianceControlStore(store);
  const playbookStore = new PlaybookStore(store);
  const playbookHuntStore = new PlaybookHuntStore(store);
  const playbookControlStore = new PlaybookControlStore(store);
  const findingTaskStore = new FindingTaskStore(store); // #1418 per-finding analyst tasks
  const assetOverridesStore = new AssetOverridesStore(store);
  const hostDuplicateDismissalStore = new HostDuplicateDismissalStore(store);
  const iocAliasStore = new IocAliasStore(store); // #82: analyst IOC merges (survive re-synthesis)
  const synthMetaStore = new SynthMetaStore(store);
  const aiCostStore = new AiCostStore(store);
  const correlationProfileStore = new CorrelationProfileStore(store);
  const secondOpinionStore = new SecondOpinionStore(store);
  const importMetaStore = new ImportMetaStore(store);
  const dropStatusStore = new DropStatusStore(store); // evidence drop-folder last-sweep summary
  // #76: import undo/redo. Depth is the number of import levels kept (each = a full timeline+IOC copy).
  const importUndoStore = new ImportUndoStore(
    store,
    Number(process.env.DFIR_IMPORT_UNDO_DEPTH) || undefined,
    undoMaxBytesFromEnv(),
  );
  const notionExportStore = new NotionExportStore(store);
  const clickupExportStore = new ClickUpExportStore(store);
  const irisExportStore = new IrisExportStore(store);
  const lateralPathDismissStore = new LateralPathDismissStore(store);
  const reportWriter = new ReportWriterImpl(store, stateStore, {
    custodyStore,
    // #3548: full report projections read the case-open panels' shared state and keep per revision.
    sharedState: caseOpenState(store, stateStore),
    // Signs the custody manifest that travels inside a redacted package. Same secret createApp
    // loads; loadOrCreateInstanceSecret reads the persisted file, so both see the same value.
    instanceSecret: loadOrCreateInstanceSecret(store.casesRoot),
    scope: new ScopeStore(store),
    // The report renders the scope ledger; assembling it from the stores is composition's job, not
    // the writer's, so it is handed in as a callback.
    // #3230: the analyst's containment states ride along with the scope ledger.
    hostScope: async (caseId: string) =>
      withContainment(
        await loadHostScopeLedger(
          {
            state: stateStore,
            superTimeline: superTimelineStore,
            decisions: hostScopeStore,
            scope: new ScopeStore(store),
            assetOverrides: assetOverridesStore,
            fleet: velociraptorClientStore,
            dismissals: hostDuplicateDismissalStore,
            // #3342: the same false-positive view the Scope & Clearance panel shows. A read only.
            falsePositives: { load: (id: string) => new FalsePositiveStore(store).peek(id) },
          },
          caseId,
        ),
        {
          containment: new ContainmentStore(store),
          falsePositives: new FalsePositiveStore(store),
          assetOverrides: assetOverridesStore,
          fleet: velociraptorClientStore,
          clockSkew: clockSkewStore,
          dismissals: hostDuplicateDismissalStore,
        },
        caseId,
        (id) => stateStore.load(id),
      ),
    // #2670: the Threat hunt summary's data (null outside hunt mode).
    huntReport: (caseId: string) =>
      loadHuntReportData(
        {
          incidentTypeStore,
          veloHuntStore,
          huntInventoryStore,
          huntClientLinkStore,
          clientProfileStore,
          previousHunt: huntComparisonSource({ ...huntBaselineDeps, inventories: huntInventoryStore }),
          pending: huntPendingSource({ ...huntBaselineDeps, inventories: huntInventoryStore }),
        },
        caseId,
      ),
    // #3235: the byte rollup over the report's filtered rows, with the same filters on the raw record.
    dataLeaving: (caseId, forensic) =>
      loadReportDataLeaving(
        {
          state: stateStore,
          superTimeline: superTimelineStore,
          assetOverrides: assetOverridesStore,
          fleet: velociraptorClientStore,
          scope: new ScopeStore(store),
          falsePositives: new FalsePositiveStore(store),
        },
        caseId,
        forensic,
      ),
    falsePositives: new FalsePositiveStore(store),
    reportMeta: reportMetaStore,
    customerExposure: new CustomerExposureStore(store),
    notebook: notebookStore,
    assetOverrides: assetOverridesStore,
    // Paired with assetOverrides so hostRanking() resolves a host's short-name/FQDN spellings onto
    // one canonical name, same as the hostScope callback just above.
    fleet: velociraptorClientStore,
    playbook: playbookStore,
    reportTemplates: reportTemplateStore,
    reportTemplateControl: reportTemplateControlStore,
    kevStore,
    hypothesisStore,
    synthMeta: synthMetaStore,
    lateralPathDismissals: lateralPathDismissStore,
    reportVersions: reportVersionStore,
    analysisRuns: analysisRunStore,
    complianceControl: complianceControlStore,
    clockSkew: clockSkewStore,
    hostDuplicateDismissals: hostDuplicateDismissalStore,
  });

  return {
    demoMode,
    onJobChange: (listener: (caseId: string) => void): void => void jobChangeListeners.add(listener),
    store,
    teamAuth,
    writerGuard,
    logger,
    stateLock,
    operationalMetrics,
    stateStore,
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
    artifactBundleStore,
    reportTemplateStore,
    dashboardViewStore,
    taggerStore,
    rulePackStore,
    sigmaRules,
    iocWhitelistStore,
    importerStore,
    nsrlStore,
    customToolStore,
    mcpServerStore,
    nsrlDbConfigFile,
    nsrlDbEnvManaged,
    nsrlDb,
    kevStore,
    updateCheckStore,
    serverSetStore,
    cloudAccountVault,
    cloudCollectProviders,
    cloudQueryUsage,
    cloudQueryBudget,
    appVersion,
    updateRepo,
    notificationStore,
    slashCommandChannelStore,
    watsonMirrorStore,
    notifier,
    dashboardBaseUrl,
    veloHuntStore,
    huntInventoryStore,
    huntGradingDeps: huntGrading.deps,
    clientProfileStore,
    huntClientLinkStore,
    huntOutcomeStore,
    huntRunSnapshotStore,
    veloMonitorStore,
    pushTokenStore,
    pushToken,
    veloMonitorPollSeconds,
    clientInventoryFor,
    velociraptorClientStore,
    hub,
    jobManager,
    reportMetaStore,
    reportVersionStore,
    analysisRunStore,
    reportTemplateControlStore,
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
    dwellWindowStore,
    clockSkewStore,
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
    iocAliasStore,
    synthMetaStore,
    aiCostStore,
    correlationProfileStore,
    secondOpinionStore,
    importMetaStore,
    dropStatusStore,
    importUndoStore,
    notionExportStore,
    clickupExportStore,
    irisExportStore,
    lateralPathDismissStore,
    reportWriter,
  };
}

/** Everything a real server run constructs once. `buildAppOptions` consumes the whole object. */
export type RuntimeStores = ReturnType<typeof createRuntimeStores>;
