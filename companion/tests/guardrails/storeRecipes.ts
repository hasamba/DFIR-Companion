// How storeClassLaws.test.ts builds and drives each class under src/ that writes a file.
//
// A new such class fails that test until it has a line here: a recipe, or a reason why not. Most
// need no code: a class with load(caseId) and save(caseId, value) is driven by those two. Give a
// class that ADDS records an `add` and a `read`, so that simultaneous additions are checked too.
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import type { CaseStore } from "../../src/storage/caseStore.js";

/** Every record id the laws use. */
const EVERY_ID = [
  ..."alpha bravo charlie delta echo foxtrot".split(" ").map((n) => `token${n}`),
  ..."__proto__ constructor toString".split(" "),
];

export interface StoreEnv {
  readonly cases: CaseStore;
  readonly caseId: string;
  readonly dir: string;
}

/* The harness drives classes it knows nothing about; each recipe states its own shapes. */
export type Store = Record<string, (...args: unknown[]) => Promise<unknown>>;

export interface Recipe {
  /** Source file under src/. */
  readonly file: string;
  /** Constructor arguments; default is (cases). */
  readonly args?: (env: StoreEnv) => unknown[];
  /** Add one record carrying `token`. Without it, the class must have load() and save(). */
  readonly add?: (store: Store, env: StoreEnv, token: string) => Promise<unknown>;
  /** Everything stored, for finding the tokens again. */
  readonly read?: (store: Store, env: StoreEnv) => Promise<unknown>;
  /** For a load/save store whose empty load() cannot be saved back. */
  readonly sample?: unknown;
  /** add() replaces one value, so only the last of several additions is meant to stay. */
  readonly single?: boolean;
  /** `sample` only gets past an empty load(); it is not a whole record, so it is not compared. */
  readonly partialSample?: boolean;
  /** An append-only log: it never renames, so the rename fault does not apply. */
  readonly appends?: boolean;
  /** The store takes no case id: load() and save(value). */
  readonly global?: boolean;
}

export type Entry = Recipe | { readonly file: string; readonly skip: string };

const AT = "2026-05-14T12:00:00.000Z";
const root = (env: StoreEnv): unknown[] => [env.dir];
const file = (env: StoreEnv): unknown[] => [join(env.dir, "store.json")];
const list = (s: Store, env: StoreEnv): Promise<unknown> => s.list(env.caseId);
const load = (s: Store, env: StoreEnv): Promise<unknown> => s.load(env.caseId);
const loadAll = (s: Store): Promise<unknown> => s.load();

/** A per-case store with load(caseId) and `method(caseId, ...)`. */
const perCase = (
  path: string,
  method: string,
  input: (token: string) => unknown[],
  read: Recipe["read"] = load,
): Recipe => ({
  file: path,
  add: (s, env, t) => s[method](env.caseId, ...input(t)),
  read,
});

/** A store where `method(caseId, ...)` replaces one value. */
const one = (path: string, method: string, input: (token: string) => unknown[]): Recipe => ({
  ...perCase(path, method, input),
  single: true,
});

const plain = (path: string, extra: Omit<Recipe, "file"> = {}): Recipe => ({ file: path, ...extra });
const skip = (path: string, reason: string): Entry => ({ file: path, skip: reason });

export const STORES: Readonly<Record<string, Entry>> = {
  ActivityLogStore: {
    ...perCase("analysis/activityLog.ts", "add", (t) => [{ category: "ai", action: "a", detail: t }]),
    appends: true,
  },
  CommentsStore: perCase("analysis/comments.ts", "add", (t) => [
    { targetType: "case", targetId: "case", author: "alice", text: t },
  ]),
  HypothesisStore: perCase("analysis/hypothesisStore.ts", "add", (t) => [{ title: t }]),
  NotebookStore: perCase("analysis/notebookStore.ts", "add", (t) => [{ text: t, type: "note" }]),
  PlaybookStore: perCase("analysis/playbookStore.ts", "add", (t) => [{ title: t }]),
  PinnedFindingsStore: {
    ...perCase("analysis/pinnedFindings.ts", "pin", (t) => [{ findingId: t }]),
    args: (env) => [env.cases, 50], // the default cap is 5
  },
  FindingWorkflowStore: perCase("analysis/findingWorkflow.ts", "patch", (t) => [t, { assignee: t }]),
  FindingOutcomeStore: perCase("analysis/findingOutcome.ts", "patch", (t) => [t, { note: t }]),
  AssetOverridesStore: perCase("analysis/assetOverrides.ts", "addAsset", (t) => [{ name: t, type: "host" }]),
  CustomEntitiesStore: plain("analysis/anonEntities.ts", { sample: [{ value: "alice", category: "USER" }] }),
  DiscoveredEntitiesStore: perCase("analysis/anonDiscovered.ts", "addDiscovered", (t) => [
    [{ value: t, category: "HOST" }],
  ]),
  IocAliasStore: perCase("analysis/iocAlias.ts", "add", (t) => [t, "ioc-1"]),
  IocAttributionStore: perCase("analysis/iocAttributionStore.ts", "set", (t) => [t, "attacker", "alice"]),
  CollectionPlanStore: perCase("analysis/collectionPlanStore.ts", "set", (t) => [
    t,
    { state: "na", reason: t },
  ]),
  LateralPathDismissStore: perCase("analysis/lateralPathDismiss.ts", "add", (t) => [[t, "acme-dc01"], t]),
  HuntOutcomeStore: perCase("analysis/huntOutcomeStore.ts", "update", (t) => [
    (cur: unknown[]) => [...cur, { huntId: t }],
  ]),
  HuntFingerprintStore: perCase(
    "analysis/ai/watson/velo/huntFingerprintStore.ts",
    "add",
    (t) => [[t]],
    async (s, env) => [...((await s.load(env.caseId)) as Set<string>)],
  ),
  HuntReportedRunStore: perCase(
    "analysis/huntReportedRunStore.ts",
    "add",
    (t) => [[t]],
    async (s, env) => [...((await s.load(env.caseId)) as Set<string>)],
  ),
  DwellWindowStore: perCase(
    "analysis/dwellWindowStore.ts",
    "add",
    (t) => [{ label: t, start: AT, end: "2026-05-15T12:00:00.000Z" }],
    list,
  ),
  PushTokenStore: {
    file: "analysis/pushTokenStore.ts",
    add: (s, env, t) => s.set(env.caseId, t, AT),
    read: (s, env) => s.get(env.caseId),
    single: true,
  },
  ToolRunLedger: perCase(
    "integrations/tools/toolRunLedger.ts",
    "record",
    (t) => [
      {
        toolId: t,
        input: `imports/${t}`,
        originalName: t,
        scannedPath: t,
        sha256: "0".repeat(64),
        bytes: 1,
        output: "0001_output.json",
      },
    ],
    list,
  ),
  JiraExportStore: perCase("integrations/jira/jiraExportStore.ts", "record", (t) => [
    Object.fromEntries([[t, { id: t, key: t, projectKey: "P" }]]),
  ]),
  ServiceNowExportStore: perCase("integrations/servicenow/servicenowExportStore.ts", "record", (t) => [
    Object.fromEntries([[t, { id: t, number: t }]]),
  ]),
  SocratesSettledStore: perCase(
    "integrations/socrates/socratesSettledStore.ts",
    "mark",
    (t) => [t, "imported"],
    list,
  ),
  VeloHuntStore: perCase(
    "analysis/veloHuntStore.ts",
    "upsert",
    (t) => [{ huntId: t, bundleId: "b", bundleName: t, artifacts: [], launchedAt: AT, status: "waiting" }],
    list,
  ),
  VeloMonitorStore: perCase(
    "analysis/veloMonitorStore.ts",
    "upsert",
    (t) => [
      { id: t, clientId: "C.1", artifact: t, pollSeconds: 60, cursor: 0, status: "active", createdAt: AT },
    ],
    list,
  ),
  AuditCursorStore: {
    file: "analysis/auditExportCursor.ts",
    args: file,
    add: (s, env, t) => s.set(t, env.caseId, 1),
    // get() answers a number, so the file is read for the destination ids.
    read: async (_s, env) => readFile(join(env.dir, "store.json"), "utf8"),
  },
  NsrlStore: {
    file: "analysis/nsrlStore.ts",
    args: file,
    add: (s, _env, t) => s.addMany([Buffer.from(t).toString("hex").padEnd(32, "0")]),
    read: async (s) =>
      String(await s.exportText())
        .split("\n")
        .map((line) => Buffer.from(line.trim(), "hex").toString().replace(/\0+$/, "")),
  },
  IocWhitelistStore: {
    file: "analysis/iocWhitelistStore.ts",
    args: file,
    add: (s, _env, t) => s.add({ match: "exact", pattern: t }),
    read: loadAll,
  },
  CustomToolStore: {
    file: "integrations/tools/customToolStore.ts",
    args: file,
    add: (s, _env, t) => s.add({ name: t, binary: "/opt/tool" }),
    read: loadAll,
  },
  SlashCommandChannelStore: {
    file: "analysis/slashCommandStore.ts",
    args: file,
    add: (s, env, t) => s.bind(t, env.caseId),
    read: (s) => s.loadAll(),
  },
  ClientProfileStore: {
    file: "analysis/clientProfileStore.ts",
    args: root,
    // The id is also a file name, so it has its own alphabet; the token travels in the name.
    add: (s, _env, t) =>
      s.create({ id: `p-${t.toLowerCase().replace(/_/g, "x")}`, name: t, createdAt: AT, updatedAt: AT }),
    read: (s) => s.list(),
  },
  ArtifactBundleStore: {
    file: "analysis/artifactBundleStore.ts",
    args: root,
    add: (s, _env, t) => s.save({ name: t, description: t, artifacts: ["a"] }),
    read: (s) => s.list(),
  },
  TemplateStore: {
    file: "analysis/templateStore.ts",
    args: root,
    add: (s, _env, t) => s.save({ name: t, description: t }),
    read: (s) => s.list(),
  },
  DashboardViewStore: {
    file: "analysis/dashboardViewStore.ts",
    args: root,
    add: (s, _env, t) => s.save({ name: t, sections: [] }),
    read: (s) => s.list(),
  },
  UsedCaseIds: {
    file: "storage/usedCaseIds.ts",
    args: (env) => [env.dir, () => true],
    add: (s, _env, t) => s.remember([t]),
    read: (s) => s.list(),
  },

  AiControlStore: plain("analysis/aiControl.ts"),
  AnonControlStore: plain("analysis/anonControl.ts"),
  CaseMainSourceStore: plain("analysis/caseMainSourceStore.ts"),
  ClockSkewStore: plain("analysis/clockSkewStore.ts"),
  CorrelationProfileStore: plain("analysis/correlationProfile.ts"),
  CustomerExposureStore: plain("analysis/customerExposure.ts", { sample: { results: [] } }),
  CustomerStore: plain("analysis/customerStore.ts"),
  EnrichControlStore: plain("enrichment/enrichControl.ts", { sample: { providers: ["misp"] } }),
  FalsePositiveStore: plain("analysis/falsePositive.ts"),
  HuntClientLinkStore: plain("analysis/huntClientLink.ts", {
    sample: { clientId: "C.1", linkedAt: AT },
  }),
  HuntRunSnapshotStore: plain("analysis/huntRunSnapshotStore.ts"),
  ImportUndoStore: plain("analysis/importUndo.ts"),
  IndicatorCheckStore: plain("analysis/indicatorCheckStore.ts", {
    partialSample: true,
    sample: { run: { id: "r" } },
  }),
  LearnedPatternStore: plain("analysis/learnedPatternStore.ts"),
  PlaybookHuntStore: plain("analysis/playbookHuntStore.ts"),
  PlaybookLanguageHuntStore: plain("analysis/playbookLanguageHunts.ts"),
  ScopeStore: plain("analysis/scope.ts"),
  SecondOpinionStore: plain("analysis/secondOpinionStore.ts", {
    partialSample: true,
    sample: { runAt: AT, deltas: [] },
  }),
  SourceTrustStore: plain("analysis/sourceTrustStore.ts"),
  StarredReportStore: plain("analysis/starredReportStore.ts", {
    sample: { markdown: "x", savedAt: AT, eventCount: 1 },
  }),
  // update() commits two files (the history, then the chat): the second-write law needs both.
  WatsonChatStore: perCase("analysis/ai/watson/chatStore.ts", "update", (t) => [
    (chat: { turns: unknown[] }) => ({
      ...chat,
      turns: [...chat.turns, { id: t, role: "analyst", text: t, at: AT }],
    }),
  ]),
  VelociraptorClientStore: {
    file: "analysis/velociraptorClientStore.ts",
    args: file,
    add: (s, _env, t) => s.save([{ clientId: t }], AT),
    read: loadAll,
    single: true,
  },

  // One value per case: only the damaged and half-write laws apply.
  ComplianceControlStore: one("analysis/complianceControl.ts", "set", () => [{}]),
  ConfidenceControlStore: one("analysis/confidenceControl.ts", "set", () => [{}]),
  ForensicGateControlStore: one("analysis/forensicGateControl.ts", "set", () => [{}]),
  PlaybookControlStore: one("analysis/playbookControl.ts", "set", () => [{}]),
  ReportTemplateControlStore: one("reports/reportTemplateControl.ts", "set", () => [{}]),
  ClickUpExportStore: one("integrations/clickup/clickupExportStore.ts", "record", (t) => [{ listId: t }]),
  IrisExportStore: one("integrations/iris/irisExportStore.ts", "record", (t) => [t]),
  NotionExportStore: one("integrations/notion/notionExportStore.ts", "record", (t) => [{ pageId: t }]),
  HuntInventoryStore: one("analysis/huntInventoryStore.ts", "update", () => [(cur: unknown) => cur]),
  ReportMetaStore: one("reports/reportMeta.ts", "update", () => [(cur: unknown) => cur]),
  RemediationStore: one("analysis/remediationBoundary.ts", "update", () => [
    (boundaries: unknown[]) => ({ boundaries, result: null }),
  ]),
  PresidioPendingStore: one("analysis/presidioPending.ts", "hold", (t) => [
    [{ value: t, category: "HOST" }],
    "synthesis",
  ]),
  FindingTaskStore: perCase("analysis/findingTaskStore.ts", "upsert", (t) => [
    { [t]: { title: t, steps: [], doneWhen: t, sourceHash: t, writtenAt: AT, engine: "ai" } },
    // Every id the laws use is live: upsert drops the rest on purpose.
    EVERY_ID,
  ]),
  SynthMetaStore: one("analysis/synthMeta.ts", "markOutOfDate", (t) => [t]),
  UpdateCheckStore: {
    file: "analysis/updateCheckStore.ts",
    args: file,
    add: (s, _env, t) => s.setResult({ latest: t }),
    read: loadAll,
    single: true,
  },
  HostDuplicateDismissalStore: perCase("analysis/hostDuplicateDismissals.ts", "append", (t) => [
    { canonical: t, other: "acme-dc01", dismissedAt: AT, dismissedBy: "alice" },
  ]),
  WatsonHistoryStore: {
    ...perCase(
      "analysis/ai/watson/historyStore.ts",
      "append",
      (t) => [[{ id: t, role: "analyst", text: t, at: AT }]],
      (s, env) => s.page(env.caseId, { limit: 50 }),
    ),
    appends: true,
  },

  // No recipe. Each reason says what stands in the way.
  AiAgentPackStore: skip("analysis/aiAgentPack.ts", "installs a signed rule pack; needs a release fixture"),
  AiAgentRunStore: skip("analysis/aiAgentRunStore.ts", "needs a full run record"),
  AiAuthoredTextStore: skip("analysis/aiAuthoredText.ts", "a bounded set of fingerprints, not records"),
  AiCostStore: skip("analysis/aiCost.ts", "sums usage; there is no record to find again"),
  AnalysisRunStore: skip("analysis/analysisRunStore.ts", "a hash chain; needs manifest fixtures"),
  AnonMapStore: skip("analysis/anonMap.ts", "writes only through an anonymizer pass"),
  AttributionAssertionStore: skip("analysis/attributionAssertionStore.ts", "needs linked evidence"),
  AuditExportStore: skip("analysis/auditExportStore.ts", "needs a configured destination"),
  AuthStore: skip("auth/authStore.ts", "SQLite; covered by tests/auth"),
  BackupManager: skip("storage/backupManager.ts", "copies whole case folders; covered by its own tests"),
  CaseSqliteWorkerPool: skip("analysis/caseSqliteWorkerPool.ts", "worker pool, not a record store"),
  CaseStore: skip("storage/caseStore.ts", "the case folder itself; storeLaws.test.ts races case creation"),
  CloudAccountVault: skip(
    "integrations/cloudAccounts/cloudAccountVault.ts",
    "needs a key file and real credential shapes",
  ),
  CloudCoverageStore: skip("analysis/cloudCoverage.ts", "folds provider coverage drafts"),
  CloudWeaknessStore: skip("analysis/cloudWeaknessStore.ts", "folds provider weakness drafts"),
  CockpitStore: skip("analysis/cockpitStore.ts", "needs card ids from a case"),
  CollectionGenerationStore: skip("analysis/collectionGenerationStore.ts", "needs an imported artifact"),
  CollectorBuildStore: skip("analysis/collectorBuildStore.ts", "needs a full build record and secrets"),
  ContainmentStore: skip("analysis/containmentStore.ts", "append needs a current-state callback and proof"),
  CustodyStore: skip("analysis/custody.ts", "hash-chained append-only log"),
  DropReviewStore: skip("analysis/dropReviewStore.ts", "needs a drop folder listing"),
  DropStatusStore: skip("analysis/dropStatus.ts", "one sweep record, no load/save pair"),
  EvidenceAttestationStore: skip(
    "analysis/evidenceAttestationStore.ts",
    "needs an evidence class per record",
  ),
  FindingSeverityRestoreStore: skip("analysis/findingSeverityRestore.ts", "needs a case finding"),
  HandoffCheckpointStore: skip("analysis/handoffCheckpointStore.ts", "needs a full checkpoint"),
  HostScopeStore: skip("analysis/hostScopeStore.ts", "needs a full decision record"),
  HuntHeldStore: skip("analysis/huntHeldStore.ts", "needs held drop files"),
  HuntLibraryStore: skip("analysis/huntLibraryStore.ts", "needs a parsable query per entry"),
  HuntRequirementStore: skip("analysis/huntRequirementStore.ts", "needs a full requirement record"),
  ImportMetaStore: skip("analysis/importMeta.ts", "one record per import, no save"),
  ImporterStore: skip("analysis/importerStore.ts", "needs a valid importer spec"),
  IncidentTypeStore: skip("analysis/incidentTypeStore.ts", "read-only types and one record per case"),
  JevGradeStore: skip("analysis/ai/jev/jevGradeRecord.ts", "needs graded rows"),
  KevStore: skip("analysis/kevStore.ts", "ingests a feed document"),
  McpReportStore: skip("integrations/mcp/mcpReportStore.ts", "needs a full report"),
  McpServerStore: skip("integrations/mcp/mcpServerStore.ts", "needs a server definition"),
  MobileBackupGenerationStore: skip("analysis/mobileBackupGenerationStore.ts", "needs imported artifacts"),
  NotificationConfigStore: skip("analysis/notificationStore.ts", "needs a channel definition"),
  NsrlDb: skip("analysis/nsrlDb.ts", "read-only SQLite database"),
  OperationalMetricsStore: skip("analysis/operationalMetrics.ts", "buffered counters"),
  PackLayout: skip("analysis/rulePackLayout.ts", "rule pack folders"),
  QueryUsageStore: skip("integrations/cloudCollect/collectBudget.ts", "counts submissions; no record"),
  ReportGeneration: skip("reports/reportGeneration.ts", "a staged publication, no state"),
  ReportReleaseStore: skip("reports/reportReleaseStore.ts", "needs generated reports"),
  ReportTemplateStore: skip("reports/reportTemplateStore.ts", "needs a full template"),
  ReportVersionStore: skip("reports/reportVersionStore.ts", "needs generated reports"),
  ReportWorkflowStore: skip("reports/reportWorkflowStore.ts", "needs a report version"),
  SafetyStopCaptureStore: skip("analysis/ai/safetyStopCapture.ts", "write-once capture files"),
  SavedHuntStore: skip("analysis/savedHuntStore.ts", "needs a parsable query per hunt"),
  SensitiveLocationStore: skip("analysis/sensitiveLocation.ts", "needs a validated location"),
  ServedLocationStore: skip("analysis/servedLocation.ts", "needs a validated location"),
  ServerSetStore: skip("integrations/serverSets/serverSetStore.ts", "encrypted server definitions"),
  SocratesJobStore: skip("integrations/socrates/socratesJobStore.ts", "needs a full job"),
  StaticReportAttestationStore: skip(
    "analysis/staticReportAttestationStore.ts",
    "needs a report fingerprint",
  ),
  TaggerStore: skip("analysis/taggerStore.ts", "a YAML rule file"),
  VelociraptorClient: skip("integrations/velociraptor/velociraptorApi.ts", "an API client"),
  WatsonRosterUnreadable: skip("analysis/ai/watson/rosterRead.ts", "an error value, not a store"),
  WatsonMirrorStore: skip("integrations/telegram/watsonMirrorStore.ts", "needs a bound chat"),
};
