import type { WatsonFlowWatch } from "../analysis/ai/watson/velo/launchTypes.js";
import type { AttackerSyncResult } from "../analysis/attackerAddressSync.js";
import type { DemoteOptions } from "../analysis/gradeMark.js";
import type { Request, Response } from "express";
import type { ArtifactProvenance, CaseStore } from "../storage/caseStore.js";
import type { Logger } from "../logging/logger.js";
import type { ImportDebugRecorder } from "../analysis/importDebug.js";
import type { SuperEvictionTally } from "../analysis/superTimelineStore.js";
import type { AiAgentHostOptions } from "../analysis/aiAgentHostLabels.js";
import type { VeloUploadsOutcome } from "./veloUploadFields.js";
import type { DropFingerprint, DropMoveTo, ProcessedVersion } from "../analysis/dropScan.js";
import type { AppOptions } from "../server.js";
import type { CaptureMetadata } from "../types.js";
import type { VeloHuntJobView } from "../analysis/veloHuntStore.js";
import type { AiControl, SkipHeldResult } from "../analysis/aiControl.js";
import type { ImportLock } from "../analysis/importLock.js";
import type { ImporterRegistry, ImporterPrecedence } from "../analysis/importerStore.js";
import type { ServerClients } from "../integrations/serverSets/types.js";
import type { EnrichmentProvider } from "../enrichment/provider.js";
import type { ProviderHealthCache } from "../enrichment/providerHealth.js";
import type { NsrlDb } from "../analysis/nsrlDb.js";
import type { ImporterFailure, AiError, ImporterRunStat } from "../analysis/diagnostics.js";
import type { Severity, InvestigationState, ForensicEvent } from "../analysis/stateTypes.js";
import type { ImportBaseline } from "../analysis/importBaseline.js";
import type { ToolConfig } from "../integrations/tools/toolConfig.js";
import type { ToolRunCache } from "../integrations/tools/toolProvenance.js";
import type { CustomTool } from "../integrations/tools/customToolStore.js";
import type { SocratesJobStore } from "../integrations/socrates/socratesJobStore.js";
import type { VeloMonitor } from "../analysis/veloMonitorStore.js";
import type { HuntDeployInput } from "../analysis/huntOutcomes.js";
import type { HuntUpload } from "../integrations/velociraptor/velociraptorApi.js";
import type { PlaybookTask } from "../analysis/playbook.js";
import type { PlaybookControl } from "../analysis/playbookControl.js";
import type { NotificationEvent } from "../analysis/notifications.js";
import type { ImportCounts } from "../analysis/importNotification.js";
import type { CombinedLogImportOptions } from "../analysis/combinedLogImport.js";
import type { CloudBatchHooks } from "../analysis/ingest/cloudStreamImport.js";
import type { PerCaseMap, PerCaseSet } from "../storage/caseKeyedState.js";
import type { WatsonMirror } from "../integrations/telegram/watsonMirror.js";
import type { CoverageAccessUnknown } from "../analysis/cloudCoverage.js";
import type { ImportItemCursor } from "../analysis/importItemCursor.js";
import type { ImportFromHandleInput } from "./importFromHandle.js";

/** What importing a parked encrypted collection came to (#3336). */
export type OfflineUnlockResult =
  | { status: "wrong-password"; reason: string }
  | {
      status: "done";
      movedTo: string;
      outcome: { ok: boolean; reason?: string; warning?: string; deferred?: string; counts?: ImportCounts };
    };

/**
 * Velociraptor offline collection imports (#3336), built in composition/offlineCollectionUpload.ts
 * and reached through RouteContext because a route may not import composition.
 */
export interface OfflineCollectionsPort {
  /** True when the upload was an offline collection zip and the request has been answered. */
  upload(ctx: RouteContext, req: Request, res: Response, input: ImportFromHandleInput): Promise<boolean>;
  /** Import a collection parked in drop/_encrypted/ with the analyst's password (used once, never stored). */
  unlock(
    ctx: RouteContext,
    a: { caseId: string; dropDir: string; rel: string; password: string },
  ): Promise<OfflineUnlockResult>;
}

/**
 * Dependencies shared across more than one route domain, built once in createApp and passed to
 * every registerXRoutes(app, ctx). Domain-local state (per-domain timers/caches) does NOT go here —
 * it stays as closure state inside the owning domain module. Fields are added here only when a
 * second domain needs them ("graduate on demand").
 *
 * Live state that createApp constructs AFTER this object (or rebinds at runtime, e.g. nsrlDb on
 * Settings → NSRL, importerRegistry after an async load) is exposed as an accessor function so
 * consumers always read the current binding rather than a value captured at construction time.
 */
/**
 * Options bag every pipeline.importX(...) call takes: the stored label + id prefix, the import
 * timestamp, an optional progress callback, an optional severity floor, and an optional cancel
 * signal. Shared by dispatchImport (graduated below) and the createApp import seams.
 */
export type ImportBase = {
  label: string;
  idPrefix: string;
  importedAt: string;
  onProgress?: (done: number, total: number, cursor?: ImportItemCursor) => void | Promise<void>;
  onParseProgress?: (done: number, total: number, detail?: string) => void | Promise<void>;
  minSeverity?: Severity;
  signal?: AbortSignal;
  startBatch?: number;
  resumeFrom?: ImportItemCursor; // #3293: CSV/log resume at an item offset — read only by analyzeCsv/analyzeLog
  // Analyst-declared web-log trailer profile (#993) — read only by the "combinedlog" importer;
  // every other kind ignores it.
  combinedLog?: CombinedLogImportOptions;
  // Analyst-declared host for this import (#1496) — read by the Windows-log importers (Chainsaw,
  // Hayabusa, Velociraptor) as the collector fallback, and by KAPE for its hostless rows (#3610).
  assetHost?: string;
  // The machine-name slot of the KAPE output path the file came from (#3610) — read only by the KAPE
  // import, and used only when it matches a host the case already knows (composition/kapeImportHost.ts).
  kapeFolderHost?: string;
  // This attempt's debug recorder (#1736): importers report column mapping, skipped-row reasons and
  // fallbacks to it. Owned by whoever started the attempt; see analysis/importDebug.ts.
  debug?: ImportDebugRecorder;
  // This import's own tally of what the super-timeline cap dropped in a batched Velociraptor run
  // (#2816) — fed only by that importer; the import's record adds it to what the settle reports.
  superEvictions?: SuperEvictionTally;
  // A live collection's page of a kind whose whole-export summaries the collection builds once
  // (#2482) — read only by the streamed cloud import; every other kind ignores it.
  skipSummaries?: boolean;
  // A live collection page's Cloud Coverage group (#2538) — read only by the streamed cloud import.
  coverageGroup?: string;
  // #3231: that page's permission check could not run — read only by the streamed cloud import.
  coverageAccessUnknown?: CoverageAccessUnknown;
  // A drop-folder batch's hooks (#2540) — read only by the streamed cloud import.
  cloudBatch?: CloudBatchHooks;
  // The file is a report a Velociraptor artifact uploaded — read only by the Hayabusa importer, which
  // then titles its rows "Velociraptor Hayabusa:".
  fromVelociraptor?: boolean;
};

/**
 * Where an ingestStreamed import's host comes from: a declared host (#1496), or a drop file's KAPE
 * folder candidate when its path declares none (#3610, composition/kapeImportHost.ts dropImportHost).
 */
export type ImportHostInput = string | { declared?: string; kapeFolderHost?: string };

/**
 * A job-bound caller's hooks for the model call (#1629). Used only for an AI kind (csv/log) and only
 * past the AI-off gate, so the row names a model exactly when one runs: `beforeModelRun` pins it,
 * and `signal` rides on the model calls so the served-model stamp (#1601) finds the job.
 */
export interface ModelCallHooks {
  signal?: AbortSignal;
  beforeModelRun?: (kind: string) => void;
}

/** What one streamed ingest settled. `counts` is absent when its settle was not seen (#2982). */
export interface StreamedIngestResult {
  /** Set by a tool run whose output format was only guessed (#1795). */
  warning?: string;
  storedName: string;
  addedEvents: number;
  addedIocs: number;
  analyzed: boolean;
  /** The settled diff's counts, for a drop sweep's "import finished" message — unknown is never zero. */
  counts?: ImportCounts;
}

/**
 * #3839: a caller's hook into ingestStreamed, run once the evidence is on disk and before anything
 * processes it. /push registers its resumable import job here and answers its 202 only after that.
 * A returned handle gates processing on the job's slot and settles the job either way.
 */
export interface StoredEvidenceJob {
  ready(): Promise<void>;
  finish(): Promise<void>;
  fail(err: unknown): Promise<void>;
  /** Checkpoints a committed batch's item cursor on the job, so a resume skips it (#3859). */
  onProgress?(done: number, total: number, cursor?: ImportItemCursor): Promise<void>;
}
/**
 * #3884: a stored copy an ingest re-imports from instead of storing a new one — the drop folder's
 * retry of a file whose import the server stopped in the middle of. No copy, custody record or
 * imports-index line is written; the rows fold under the same stored name and sequence.
 */
export interface ReusedEvidence {
  storedName: string;
  importedAt: string;
  seq: number;
}
export type OnEvidenceStored = (stored: {
  storedName: string;
  importedAt: string;
  seq: number;
}) => Promise<StoredEvidenceJob | void>;

/** A drop-folder tool run: `submitted` when handed off to an HTTP tool (not finished), else its counts. */
export interface DropToolRun {
  submitted: boolean;
  counts?: ImportCounts;
  /** The stored tool output a finished run imported, so a batch's undo step can claim its ledger batches (#3372). */
  storedName?: string;
  /** A drop retry that reused its interrupted attempt's stored output (#3901), for the activity entry. */
  resumed?: { storedName: string; priorEvents: number };
}

/** The doorways of ingestStreamed that record their import as the Import button does. */
export type StreamedDoorway = "push" | "tool" | "drop";

export interface RouteContext {
  // ── Stable value fields ──────────────────────────────────────────────────────────────
  // Constructed before this object and never rebound; safe to read or destructure anywhere.
  readonly store: CaseStore;
  readonly options: AppOptions;
  readonly serverLogger: Logger;
  readonly appStartedAt: number;
  readonly recentImportFailures: ImporterFailure[]; // diagnostics ring, mutated in place by recordImportFailure
  readonly recentAiErrors: AiError[]; // diagnostics ring, mutated in place by recordAiError
  readonly importerRunStats: Map<string, ImporterRunStat>; // per-custom-importer last-run health (#84), keyed by importer id, mutated in place by dispatchImport
  // The HMAC secret (persisted next to the cases root) that signs/verifies case-unlock cookies. Graduated
  // for routes/casePassword.ts's unlock route: the staying case-lock GATE (createCaseLockGate) + readUnlockState
  // use the SAME secret, so it's graduated (a stable readonly value), not recomputed per module.
  readonly instanceSecret: Buffer;

  // ── Stable helper methods ────────────────────────────────────────────────────────────
  // Pure/stateless-facing helpers bound at construction; safe to destructure at registration scope.
  recordImportFailure(
    caseId: string,
    kind: string,
    filename: string,
    err: unknown,
    debug?: ImportDebugRecorder,
  ): void;
  recordAiError(caseId: string, phase: string, err: unknown): void;
  readUnlockState(req: Request, id: string, salt: string): { unlocked: boolean; remembered: boolean };
  hasAiProvider(): boolean;
  // Per-case state mutex + drop-folder + importer-reload helpers graduated for routes/caseLifecycle.ts.
  // All defined in createApp and SHARED with code that stays (the state lock backs every import/enrich/
  // synthesis write; the drop watcher re-ensures the inbox; dispatchImport/resolveImportKind read the
  // in-memory importer registry + precedence that reloadImporters/setImporterPrecedence mutate), so they
  // were graduated rather than moved. runStateExclusive is a `const` arrow bound at construction;
  // ensureDropFolders/reloadImporters are hoisted `async function` declarations (safe to bind before
  // their textual definition, like the velociraptor set):
  //   runStateExclusive  — serialize a case's load→save critical section (manual-event add here).
  //   ensureDropFolders  — create the evidence drop inbox for a case (fired on case creation).
  //   reloadImporters    — re-read the on-disk declarative-importer registry into the in-memory copy +
  //                        precedence, then fire onImporters (the importer CRUD writes call it).
  runStateExclusive<T>(caseId: string, fn: () => Promise<T>): Promise<T>;
  /**
   * One import writer per case, across EVERY import path — the import routes here, the streamed
   * ingest behind /push and MCP, the Velociraptor monitors, and the hunt collects. Held from an
   * import's state snapshot to the import-meta diff + undo checkpoint it derives from that snapshot,
   * so no foreign write can be counted as this import's own. See analysis/importLock.ts.
   */
  importLock: ImportLock;
  ensureDropFolders(caseId: string): Promise<void>;
  reloadImporters(): Promise<void>;
  // Capture→analyze machinery shared with the drop-watch ingest path and the AI-control routes
  // (all still in createApp). Graduated for routes/captures.ts's POST /captures handler:
  //   getControl         — read the per-case AI on/off + last-analyzed-seq control record.
  //   flush              — drain a case's capture buffer through the analysis pipeline.
  //   indexCaptureText   — queue a persisted screenshot for background OCR full-text indexing.
  // Stable (hoisted function declarations bound at construction); the LIVE state they touch
  // (buffers, synth in-flight, the OCR queue) is reached through the live accessors below.
  getControl(caseId: string): Promise<AiControl>;
  flush(caseId: string): Promise<void>;
  indexCaptureText(metadata: CaptureMetadata): void;
  // AI-control write path + the AI off→on catch-up, graduated for routes/aiSynthesis.ts's
  // POST /cases/:id/ai-control handler. Both STAY in createApp because the capture/synth machinery
  // they touch stays private there:
  //   setControl — persist a patch to the per-case AI control record (updates the private
  //                controlCache that backs getControl) and return the merged record; also called by
  //                createApp's flush + backfill, so it was graduated rather than moved. controlCache
  //                itself stays fully private to createApp (only getControl/setControl read/write it;
  //                no route touches it directly).
  //   backfill   — on an AI off→on transition, analyze every capture taken since lastAnalyzedSeq then
  //                kick synthesis. Used ONLY by the moved ai-control route, but stays in createApp
  //                because it's wired to the PRIVATE synth machinery (scheduleSynthesis + its
  //                synthTimers debounce map, windowSize, autoSynth) that no route reaches — graduating
  //                this one member is far less surface than exporting all of that.
  // Both are hoisted `async function` declarations, so binding them at construction (before their
  // textual definition) is safe.
  setControl(caseId: string, patch: Partial<AiControl>): Promise<AiControl>;
  backfill(caseId: string): Promise<void>;
  // #2498: the analyst accepts the gap — the held screenshots stop being owed. Queued behind the
  // case's flush and recovery in composition/captureWindows.ts; refused when `token` is stale.
  skipHeldScreenshots(caseId: string, token: string): Promise<SkipHeldResult>;
  // #3785: an automatic synthesis is debounced, queued or waiting, so GET ai-state can say
  // "synthesis scheduled" rather than "not yet synthesized" over a run that is coming.
  synthesisBusy(caseId: string): boolean;
  // Run a raw text/log blob through the full import → diff → re-synthesize pipeline (the same chain
  // as the Import button). A hoisted async function in createApp shared by the /import, /tools and
  // Velociraptor ingest paths (still there); graduated for routes/pushNotify.ts's POST /cases/:id/push.
  ingestStreamed(
    caseId: string,
    kind: string,
    text: string,
    originalName: string,
    minSeverity?: Severity,
    provenance?: ArtifactProvenance,
    assetHost?: ImportHostInput,
    modelCall?: ModelCallHooks,
    debug?: ImportDebugRecorder, // this attempt's recorder (#1736)
    undoLabel?: string, // names the undo checkpoint pushed inside the import section (#3339)
    onEvidenceStored?: OnEvidenceStored, // #3839: called after the evidence is saved, before processing
    reuse?: ReusedEvidence, // #3884: re-import this stored copy instead of storing a new one
    doorway?: StreamedDoorway, // who called, for what is recorded after the settle
  ): Promise<StreamedIngestResult>;
  // External-tool runner machinery shared between the drop-folder auto-run path + the drop batch route
  // (both still in createApp) and routes/tools.ts. Stable (hoisted function declarations bound at
  // construction), so safe to destructure at registration scope:
  //   runToolAndIngest — run a configured tool against a contained raw file and ingest its output
  //                      through the same chain as the Import button (with an optional undo checkpoint).
  //   reloadCustomTools — refresh the in-memory custom-tool list after a custom-tool CRUD mutation.
  //                      An upload also asks it to PRESERVE the original bytes as evidence (#688).
  runToolAndIngest(
    caseId: string,
    toolId: string,
    targetPath: string,
    opts?: {
      undoLabel?: string;
      preserveOriginal?: { bytes: Buffer; originalName: string };
      debug?: ImportDebugRecorder; // this attempt's recorder (#1736)
    },
  ): Promise<StreamedIngestResult>;
  reloadCustomTools(): Promise<void>;
  // Submit a file to SO-CRATES and start background polling. Zips are extracted first (SO-CRATES
  // can only ever try the password "infected"), so one call may start several jobs — one per entry.
  // Returns immediately; the caller polls GET /cases/:id/socrates/jobs.
  startSocratesAnalysis(
    caseId: string,
    input: { data: Buffer; filename: string; zipPassword?: string },
  ): Promise<{ jobIds: string[]; skippedNested: string[]; truncated: boolean }>;
  socratesJobStore: SocratesJobStore;
  // Run a raw drop-folder file through whichever transport its tool uses (spawn → runToolAndIngest,
  // http → startSocratesAnalysis). Shared with the drop poller so the "Run pending" batch behaves
  // identically to auto-run.
  // `submitted` is true when the work is ASYNCHRONOUS (handed off, not finished), so the caller logs
  // SUBMITTED instead of claiming an import that has not happened yet.
  runDropToolAndIngest(
    caseId: string,
    toolId: string,
    fullPath: string,
    // `cache` is a per-import-job memo so a batch hashes the rule set once, not once per file (#721).
    opts: { name: string; dropRelpath?: string; cache?: ToolRunCache },
  ): Promise<DropToolRun>;
  // Import machinery shared between routes/import.ts and the createApp import seams that stay
  // (the Velociraptor bundle collector reuses dispatchImport/demoteForensicForCase/resynthesize,
  // the drop-folder poller reuses moveDropFile, and the push/tool paths reuse the whitelist/NSRL/
  // deobfuscation post-processing + pushImportCheckpoint). Stable (hoisted function declarations
  // bound at construction), so safe to destructure at registration scope:
  //   dispatchImport            — route a detected import kind to the matching pipeline.importX(...).
  //   demoteForensicForCase     — drop sub-threshold telemetry to the super-timeline; returns state.
  //   resynthesizeInBackground  — fire the AI re-synthesis (+ auto-enrich) after an import lands.
  //                               ONLY an allowed synthesis trigger may call it (#1599) — see
  //                               tests/architecture/synthesisEntryPoints.test.ts.
  //   markConclusionsOutOfDate  — what every OTHER case change calls instead (#1599): persist
  //                               "conclusions out of date" and let the analyst press Re-synthesize.
  //   pushImportCheckpoint      — snapshot pre-import state onto the #76 undo stack (best-effort).
  //   applyWhitelistToCase / applyNsrlToCase / applyDeobfuscationToCase — pre-synthesis passes that
  //                               auto-mark known-good indicators + decode obfuscated commands.
  //   moveDropFile              — move a processed drop file to _processed/_failed (shared w/ poller).
  dispatchImport(kind: string, caseId: string, text: string, base: ImportBase): Promise<unknown>;
  demoteForensicForCase(caseId: string, opts?: DemoteOptions): Promise<InvestigationState>;
  /** The same demote, returning only the rows it removed — no load of the case (#1874). */
  demoteForensic(caseId: string, opts?: DemoteOptions): Promise<ForensicEvent[]>;
  /** Apply the case's `attacker` labels to its rows (#4029, composition/importDemote.ts). */
  syncAttackerRows(
    caseId: string,
    run?: <T>(caseId: string, fn: () => Promise<T>) => Promise<T>,
  ): Promise<AttackerSyncResult | null>;
  /** `analyst`: a person asked for this run now, so it supersedes a running one (#1608). */
  resynthesizeInBackground(caseId: string, opts?: { analyst?: boolean }): void;
  markConclusionsOutOfDate(caseId: string, reason: string): Promise<void>;
  /**
   * Re-read the header pill without writing a marker (skipped while work runs). A cleared Presidio
   * gate that held no synthesis uses it. Optional: contexts built by tests may omit it.
   */
  refreshAiStatus?(caseId: string): void;
  pushImportCheckpoint(
    caseId: string,
    beforeState: InvestigationState | ImportBaseline,
    label: string,
    afterState?: InvestigationState,
    /** Super-timeline rows rewritten in place (#2220): Undo writes `restore`, Redo `reapply`. */
    superRows?: { restore: ForensicEvent[]; reapply: ForensicEvent[] },
    /** The stored names whose cloud-ledger batches this step also covers (#2540: a drop batch). */
    ledgerLabels?: readonly string[],
  ): Promise<void>;
  applyWhitelistToCase(caseId: string): Promise<{ matched: number; added: number }>;
  applyNsrlToCase(caseId: string): Promise<{ matchedIocs: number; matchedEvents: number; added: number }>;
  applyDeobfuscationToCase(
    caseId: string,
    opts?: { reanalyzeStale?: boolean },
  ): Promise<{ deobfuscated: number; newIocs: number; reanalyzed: number }>;
  moveDropFile(dropDir: string, relpath: string, ok: DropMoveTo, processed?: ProcessedVersion): Promise<void>;
  fingerprintDropFile(dropDir: string, relpath: string): Promise<DropFingerprint | null>;
  // Threat-intel ENRICHMENT engine (routes/threatIntel.ts). The engine + its background reachability
  // poller stay in createApp (the poller re-arms enrichInBackground and drains enrichPending on
  // provider recovery, and resynthesize/import seams fire autoEnrichIfEnabled), so the moved enrich
  // routes reach it through these graduated members. All hoisted `function`/`async function`
  // declarations, so safe to bind at construction:
  //   enrichInBackground   — run (or re-run) IOC + process-chain enrichment for a case in the
  //                          background (force re-queries already-enriched IOCs). POST /enrich +
  //                          POST /enrich-control drive it.
  //   autoEnrichIfEnabled  — enrich a case's IOCs only if enrichment is enabled for it (fired after a
  //                          manual IOC add).
  //   enabledProvidersFor  — resolve the enrichment PROVIDER objects enabled for a case (the
  //                          bulk-enrich route enriches a selected subset with them).
  enrichInBackground(caseId: string, force?: boolean, parentRunId?: string): void;
  autoEnrichIfEnabled(caseId: string): void;
  enabledProvidersFor(caseId: string): Promise<EnrichmentProvider[]>;
  // #3169: after a bulk enrich, raise / promote the events linked to a new suspicious Athar verdict.
  atharAfterEnrich(caseId: string, onlyIocIds?: readonly string[]): Promise<unknown>;
  // Velociraptor domain machinery shared with routes/velociraptor.ts. The live-monitor + hunt-status
  // subsystems are self-rescheduling timer loops that must survive a restart, so their RESUME functions
  // (resumeVeloMonitors / resumeVeloHuntStatusPolls) run once at the END of createApp AND from POST
  // /velociraptor/reconnect. A route module can't be invoked at startup, so the whole schedule/poll/
  // resume/collect machinery STAYS in createApp and the moved routes reach the pieces they need through
  // these graduated members. The monitor/status timer MAPS (veloMonitorTimers / veloStatusTimers) stay
  // fully PRIVATE to createApp — no route mutates them directly (they go through the helpers below); only
  // veloHuntTimers is exposed (live accessor, further down) because two routes set a collect timer on it.
  // All hoisted `function` declarations, so safe to bind at construction:
  //   refreshVeloClients          — snapshot one server set's enrolled fleet into that set's client inventory.
  //   resumeVeloMonitors / resumeVeloHuntStatusPolls — re-arm persisted monitors / hunt-status polls
  //                                 (the reconnect route reuses the SAME functions createApp fires at boot).
  //   scheduleVeloMonitor / pollVeloMonitor / stopVeloMonitorTimer — arm / run-once / cancel a monitor.
  //   scheduleVeloHuntStatusPoll / pollVeloHuntStatus — arm / run-once a hunt-status poll.
  //   startVeloHuntCollect        — collect a hunt + import through the normal chain (also fired on a timer).
  //                                 Fire-and-forget: returns synchronously with what it decided, never
  //                                 drops the request (a concurrent one is coalesced — see #195).
  //   listVeloHuntJobViews        — the case's hunt jobs plus `collectActive` on every job (#1662).
  //                                 Liveness comes from the in-flight map; a persisted status is not
  //                                 proof either way (#770).
  //   ingestVeloArtifactMap / ingestVeloUploads — the /import-external hunt/flow-map + uploads ingest cores.
  //   createVeloMonitor           — build + persist + schedule one monitor (manual + auto-monitor routes);
  //                                 enables the artifact in Velociraptor's Client Monitoring table (#1409).
  //   verifyVeloMonitorEnabled    — flag a monitor whose artifact left that table (check-now route).
  //   deleteVeloMonitor           — remove a monitor + release its table entry when the companion owns it.
  //   recordHuntDeploy            — record a deployed hunt in the #157 hunting-feedback-loop ledger.
  refreshVeloClients(setId: string): Promise<number>;
  resumeVeloMonitors(): Promise<void>;
  resumeVeloHuntStatusPolls(): Promise<void>;
  resumeVeloHuntStatusPollsForCase(caseId: string): Promise<void>; // #3777: the case was reopened
  resumeSocratesJobsForCase(caseId: string): Promise<void>; // #3816: the case was reopened
  scheduleVeloMonitor(caseId: string, monitor: VeloMonitor): void;
  pollVeloMonitor(caseId: string, id: string): Promise<void>;
  stopVeloMonitorTimer(caseId: string, id: string): void;
  scheduleVeloHuntStatusPoll(caseId: string, huntId: string): void;
  cancelVeloHuntTimersForCase(caseId: string): void; // pending collect + status-poll timers of one case
  stopVeloHuntTimers(caseId: string, huntId: string): void; // one hunt's timers (the analyst cancelled it)
  pollVeloHuntStatus(caseId: string, huntId: string): Promise<void>;
  startVeloHuntCollect(caseId: string, huntId: string): "started" | "queued";
  listVeloHuntJobViews(caseId: string): Promise<VeloHuntJobView[]>;
  ingestVeloArtifactMap(
    caseId: string,
    mapJson: string,
    opts: {
      label: string;
      idBase: string;
      superOnly?: boolean;
      minSeverity?: Severity;
      hostFallback?: string;
      veloUrl?: string;
      partlyReadArtifact?: string; // the read had no source list: stamp every row (#1651)
      rows?: number; // the map's row count, which sizes it for the memory guard (#1874)
      debug?: ImportDebugRecorder; // this artifact's recorder (#1736)
    } & AiAgentHostOptions, // a sweep's shared host names, seeded into this batch's parse (#2745)
  ): Promise<{ addedEvents: number; addedIocs: number; storedName: string }>;
  // One artifact's JSON Lines file streamed from disk (#3356): an offline collection's result over the
  // in-memory cap. A file that cannot stream comes back `refused`, with the reason.
  ingestVeloArtifactFile(
    caseId: string,
    path: string,
    opts: {
      label: string;
      idBase: string;
      artifact: string;
      superOnly?: boolean;
      hostFallback?: string;
      debug?: ImportDebugRecorder;
    },
  ): Promise<
    | { refused: string }
    | { refused?: undefined; addedEvents: number; addedIocs: number; counts?: ImportCounts }
  >;
  offlineCollections?: OfflineCollectionsPort; // a Velociraptor offline collection zip (#3336)
  ingestVeloUploads(
    caseId: string,
    uploads: HuntUpload[],
    opts: { minSeverity?: Severity; label: string },
  ): Promise<VeloUploadsOutcome>;
  createVeloMonitor(
    caseId: string,
    spec: {
      clientId: string;
      artifact: string;
      pollSeconds: number;
      hostname?: string;
      minSeverity?: Severity;
      allClients?: boolean;
      alreadyEnabled?: boolean;
    },
  ): Promise<VeloMonitor>;
  verifyVeloMonitorEnabled(caseId: string, monitor: VeloMonitor): Promise<VeloMonitor>;
  deleteVeloMonitor(caseId: string, id: string): Promise<void>;
  recordHuntDeploy(caseId: string, input: HuntDeployInput): Promise<void>;
  // Playbook derivation helpers (routes/playbookHunts.ts). Both are SHARED with createApp code that
  // stays — syncPlaybook is also called by the POST /cases/:id/push/iris route, and loadPlaybookControl
  // is a dependency of syncPlaybook — so they were graduated here rather than moved. Hoisted `function`
  // declarations in createApp (defined after this literal but safe to bind, like the velociraptor set):
  //   syncPlaybook        — re-derive the checklist against current state honoring the template setting
  //                         (no-op-safe write); returns the task list.
  //   loadPlaybookControl — read the per-case IR-template toggle (defaults when no store).
  syncPlaybook(caseId: string): Promise<PlaybookTask[]>;
  //   readPlaybook        — the saved playbook, never rebuilt on a read; derives once only for a case
  //                         that has never had one saved (#3494). The panel and coach GETs use it.
  readPlaybook(caseId: string): Promise<PlaybookTask[]>;
  //   previewPlaybook     — syncPlaybook's answer with nothing saved (#2515, the AI preview).
  previewPlaybook(caseId: string): Promise<PlaybookTask[]>;
  loadPlaybookControl(caseId: string): Promise<PlaybookControl>;
  // Fire a notification event to all matching channels (best-effort, fire-and-forget). A stable
  // const arrow in createApp shared by create-case + the drop-import path (both still there);
  // graduated for routes/reportsExport.ts's POST /cases/:id/report ("Report generated" milestone).
  dispatchNotify(event: NotificationEvent): void;

  // ── LIVE accessors ───────────────────────────────────────────────────────────────────
  // Call these INSIDE the request handler (or inside per-request logic like a preflight run),
  // never hoist to registration scope. They must be re-read per request: the underlying binding
  // is created AFTER this ctx literal or reassigned at runtime (e.g. nsrlDb on Settings → NSRL,
  // importerRegistry after its async load), so a value captured once would silently go stale.
  captureBuffers(): PerCaseMap<CaptureMetadata[]> & { values(): Iterable<CaptureMetadata[]> };
  synthInFlight(): PerCaseSet;
  importerRegistry(): ImporterRegistry;
  // The active importer precedence (builtin-first / external-first). A `let` in createApp read live by
  // dispatchImport/resolveImportKind (stay) and the moved GET /importers route; PUT /importers/precedence
  // rewrites it via setImporterPrecedence. Read via importerPrecedence() INSIDE the handler (mirrors
  // importerRegistry()); the setter reassigns the SAME createApp binding the detection seam reads.
  importerPrecedence(): ImporterPrecedence;
  setImporterPrecedence(precedence: ImporterPrecedence): void;
  // Per-case IRIS / Timesketch / Velociraptor clients from the case's server set. Resolve INSIDE the
  // handler: a set edit takes effect on the next lookup.
  readonly serverClients: ServerClients;
  // Rebuild every live component fed by one DFIR_<PREFIX>_* group from the CURRENT env, returning the
  // component names rebuilt (#178). Graduated for routes/caseLifecycle.ts's POST /settings/reload:
  // applying the group into process.env is not enough on its own, because the integration clients and
  // provider sets are built once at startup — without this, "change config without a restart" changed
  // nothing. Lives in createApp because it reassigns createApp's own bindings (the enrichment
  // provider set) alongside `options`, and keeps every build* function's use inside
  // server.ts. Constructor calls only (no network) — call INSIDE the handler.
  rebuildForPrefix(prefix: string): string[];
  dropWatchEnabled(): boolean;
  enrichmentProviders(): EnrichmentProvider[];
  enrichHealth(): ProviderHealthCache;
  // Cases whose last enrich run had to skip a down provider — the background poller (createApp) drains
  // this Set on recovery. POST /cases/:id/enrich-control deletes a case from it when enrichment is
  // turned off; call ctx.enrichPending() INSIDE the handler and mutate the returned Set in place.
  enrichPending(): PerCaseSet;
  // The active NSRL RDS SQLite connection (#63) — a MUTABLE shared handle. createApp's applyNsrlToCase
  // reads it; the POST/DELETE /nsrl/db routes swap it at runtime. Read via nsrlDb() and reassign via
  // setNsrlDb() (both reach the SAME createApp `let`), never a value captured at registration.
  nsrlDb(): NsrlDb | undefined;
  setNsrlDb(db: NsrlDb | undefined): void;
  // Detect the importer kind for a filename+text (honours user-authored custom importers). A `const`
  // arrow defined in createApp AFTER this ctx literal, so it's exposed as a live accessor — call
  // ctx.resolveImportKind() INSIDE the handler to reach the current binding, then invoke the result.
  resolveImportKind(): (filename: string, text: string, debug?: ImportDebugRecorder) => string;
  // External-tool config + custom-tool list, both shared with the drop-folder code still in createApp
  // (resolveToolForExt/rawExtClaimed read customTools; the drop batch route + poller read
  // liveToolConfigs). Exposed as live accessors because they're built AFTER this ctx literal:
  //   liveToolConfigs   — a `const` arrow returning the merged built-in+custom tool config map read
  //                       LIVE from env; call ctx.liveToolConfigs() INSIDE the handler, then invoke it.
  //   customTools       — a mutable array reassigned by the async initial load + reloadCustomTools;
  //                       call ctx.customTools() per request to read the current list.
  liveToolConfigs(): () => Map<string, ToolConfig>;
  customTools(): CustomTool[];
  // Evidence drop-folder watcher state, SHARED between routes/import.ts (POST /drop/run-pending) and
  // the drop poller that stays in createApp (scanCaseDrops mutates the SAME Maps/Set). Exposed as live
  // accessors because the poller keeps writing them after this ctx literal is built — call
  // ctx.dropSeen()/dropScanning()/dropPendingLogged() INSIDE the handler and mutate the returned
  // collection in place; never capture it at registration scope:
  //   dropSeen          — per-case size+mtime snapshot used to detect a settled (fully-copied) file.
  //   dropScanning      — per-case in-flight-sweep guard (run-pending + the poller serialize on it).
  //   dropPendingLogged — per-case relpaths already logged PENDING, to dedupe the drop-log across polls.
  dropSeen(): PerCaseMap<Map<string, { size: number; mtimeMs: number }>>;
  dropScanning(): PerCaseSet;
  dropPendingLogged(): PerCaseMap<Set<string>>;
  // Fixed-delay hunt auto-collect timers, keyed by huntId. SHARED between the moved run-bundle /
  // deploy-hunt routes (which set a collect timer on it) and importVeloHuntResults (which clears it on
  // collect, still in createApp) — exposed as a live accessor so the routes mutate the SAME Map; call
  // ctx.veloHuntTimers() INSIDE the handler and set/delete on the returned map.
  veloHuntTimers(): { set(caseId: string, timer: NodeJS.Timeout, huntId: string): unknown };
  /** Watson's result watcher (Task 5), read live: an applied collection starts its watch here. */
  watsonFlowWatcher?(): WatsonFlowWatch | undefined;
  /** #2666: start Watson's quiet window for a `hunt` event already saved on the chat (a search result). */
  watsonWake?(caseId: string): void;
  /** #2647: the Telegram mirror, read live (undefined in demo mode or without a bot). */
  watsonMirror?(): WatsonMirror | undefined;
}
