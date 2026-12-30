/**
 * The two standalone Velociraptor ingest paths for a hunt or flow the Companion did NOT launch —
 * what `POST /cases/:id/velociraptor/import-external` runs when an analyst pastes a Velociraptor
 * GUI URL. Split out of composition/veloHunts.ts (#416) once that file passed the 800-line limit.
 *
 * WHY THEY ARE SEPARATE FROM THE COLLECT. A collect is a hunt-LAUNCH concern: it owns the job
 * record, the hunt-outcome ledger, the run-to-run snapshot and the undo checkpoint, because the
 * Companion started that hunt and is accountable for it end to end. An external import owns none
 * of that — there is no job to update and no outcome to fill, only "read this result set into the
 * case". Mixing them would put four kinds of bookkeeping behind an `if` on a flag.
 *
 * They deliberately MIRROR the collect's rows and uploads steps rather than share them: the two
 * paths stay decoupled, and each one's comment says where its parallel lives, so a change to the
 * super-only field mapping is visibly a change in two places rather than invisibly one.
 */
import { preGradedPipeline } from "../analysis/importPreGrade.js";
import { open } from "node:fs/promises";
import type { CaseStore } from "../storage/caseStore.js";
import type { DemoteOptions, TagOutcome } from "../analysis/gradeMark.js";
import { statusFromStore, withIngestAdmission } from "../analysis/caseIngestAdmission.js";
import type { AppOptions } from "./appOptions.js";
import type { ImportLock } from "../analysis/importLock.js";
import type { ImportBase, OnEvidenceStored, ReusedEvidence } from "../routes/context.js";
import type { AiControl } from "../analysis/aiControl.js";
import type { HuntUpload } from "../integrations/velociraptor/velociraptorApi.js";
import { parseVelociraptorJson } from "../analysis/velociraptorImport.js";
import type { AiAgentHostOptions } from "../analysis/aiAgentHostLabels.js";
import { bulkPathApplies, runVelociraptorBulk } from "../analysis/ingest/velociraptorBulk.js";
import { fileRowSource } from "../analysis/ingest/velociraptorFileImport.js";
import { probeNdjsonFileHead, UTF16_REFUSAL } from "../analysis/velociraptorFileRowStream.js";
import { applySeverityFloor } from "../analysis/severityFloor.js";
import { superTimelineCap } from "../analysis/superTimelineCap.js";
import { networkFields, stampAndLabelForWrite } from "../analysis/superWriteLabel.js";
import { settleImportOrRecover } from "../routes/importRowRecovery.js";
import { createSuperEvictionTally, type SuperEviction } from "../analysis/superTimelineStore.js";
import { diffTimeline, type TimelineDiff } from "../analysis/timelineDiff.js";
import { diffIocs, type IocsDiff } from "../analysis/iocsDiff.js";
import type { InvestigationState, Severity, ForensicEvent } from "../analysis/stateTypes.js";
import { logLine, getServerLogger } from "../logging/serverLogger.js";
import { formatImportSettled } from "../logging/importLog.js";
import type { ImportDebugRecorder } from "../analysis/importDebug.js";
import { cutAtLimitFromDebug } from "../analysis/importMeta.js";
import { emitImportDebug, logSiemFallback } from "../routes/importDebugEmit.js";
import { siemFallbackNotes } from "../routes/importNotes.js";
import type { VeloUploadsOutcome } from "../routes/veloUploadFields.js";
import { countsFromSettled, type ImportCounts } from "../analysis/importNotification.js";
import { notifyUploadsImport } from "./veloImportNotify.js";
import { createCaseNotifier } from "./caseNotifier.js";
import {
  aiGateClosed,
  EXTERNAL_REFUSAL_WORDING,
  evidenceSizeHint,
  planUploads,
  storeUploads,
  utf8Bytes,
} from "./veloEvidenceFirst.js";

// The case's rename ledger for a super-only parse (#1495): what the forensic path reads through
// importState.ts knownHostIdentity, from the snapshot this path already holds. Nothing when the
// state could not be read — the parse then runs as before.
function knownHostIdentityOf(state: InvestigationState | null): {
  knownRenames: InvestigationState["hostRenames"];
  collectorHostnames: InvestigationState["collectorHostnames"];
} {
  return { knownRenames: state?.hostRenames ?? [], collectorHostnames: state?.collectorHostnames ?? [] };
}

export interface VeloExternalIngestDeps {
  options: AppOptions;
  /** Keys the archive admission and reads the case's lifecycle (analysis/caseIngestAdmission.ts, #1920). */
  store: Pick<CaseStore, "casesRoot" | "getCaseMeta">;
  /** One import writer per case, across every import path (see analysis/importLock.ts). */
  importLock: ImportLock;
  /** The case's state lock (createApp's runStateExclusive): the settle's row writes run inside it (#1874). */
  runStateExclusive?: <T>(caseId: string, fn: () => Promise<T>) => Promise<T>;
  persistEvidence: (
    caseId: string,
    originalName: string,
    text: string,
  ) => Promise<{ storedName: string; importedAt: string; seq: number }>;
  dispatchImport: (kind: string, caseId: string, text: string, base: ImportBase) => Promise<unknown>;
  resolveImportKind: (filename: string, text: string, debug?: ImportDebugRecorder) => string;
  autoTagImported: (caseId: string, added: ForensicEvent[]) => Promise<TagOutcome>;
  /** #2930: the held tagger for a Watson paste's "held" rows the settle's leftover sweep meets. */
  tagHeld?: (caseId: string, added: ForensicEvent[]) => Promise<TagOutcome>;
  demoteForensicForCase: (caseId: string, opts?: DemoteOptions) => Promise<InvestigationState>;
  getControl: (caseId: string) => Promise<AiControl>;
  applyWhitelistToCase: (caseId: string) => Promise<{ matched: number; added: number }>;
  applyNsrlToCase: (caseId: string) => Promise<{ matchedIocs: number; matchedEvents: number; added: number }>;
  resynthesizeInBackground: (caseId: string) => void;
}

export interface VeloExternalIngest {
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
      onEvidenceStored?: OnEvidenceStored; // #3901: called once the map is stored (or reused)
      reuse?: ReusedEvidence; // #3901: an offline collection's resume re-imports this stored copy
    } & AiAgentHostOptions, // a sweep's shared host names, seeded into this batch's parse (#2745)
  ): Promise<{ addedEvents: number; addedIocs: number; storedName: string; counts?: ImportCounts }>;
  /**
   * ONE artifact's JSON Lines result file, streamed from disk (#3356) — the twin of
   * ingestVeloArtifactMap for a file too large to read whole (an offline collection's MFT or USN
   * result). The caller owns the file and its evidence: nothing is stored a second time, and `label`
   * names where the rows came from. A file that cannot stream is refused with the reason, never thrown.
   */
  ingestVeloArtifactFile(
    caseId: string,
    path: string,
    opts: VeloArtifactFileOpts,
  ): Promise<VeloArtifactFileResult>;
  ingestVeloUploads(
    caseId: string,
    uploads: HuntUpload[],
    opts: { minSeverity?: Severity; label: string },
  ): Promise<VeloUploadsOutcome>;
}

export interface VeloArtifactFileOpts {
  /** Each row's source (`sourceScreenshots`) and the settle's key: unique per file. */
  label: string;
  /** Super-only rows get the stable ids `${idBase}-e<n>`, so a re-import dedups. */
  idBase: string;
  artifact: string;
  superOnly?: boolean;
  hostFallback?: string;
  debug?: ImportDebugRecorder;
}

export type VeloArtifactFileResult =
  | { refused: string }
  | { refused?: undefined; addedEvents: number; addedIocs: number; counts?: ImportCounts };

/** The memory guard's refusal for a streamed collection result: the collection zip is the evidence. */
const OFFLINE_FILE_REFUSAL_WORDING = {
  saved: "The collection zip is kept",
  retry: "import the collection again",
};

const NO_STREAMING_SINK =
  "too large to read whole, and the batched importer that streams it is not available on this server";

/** The file's size when it can take the streamed path, else why not (the head check of #2705). */
async function fileStreamRefusal(path: string): Promise<{ refused: string } | number> {
  const fh = await open(path, "r");
  try {
    const verdict = await probeNdjsonFileHead(fh);
    if (verdict === "utf16") return { refused: UTF16_REFUSAL };
    if (verdict !== "ndjson")
      return { refused: "too large to read whole and not JSON Lines — only JSON Lines streams from disk" };
    return (await fh.stat()).size;
  } finally {
    await fh.close();
  }
}

// The diff of the merged state as imported, with no demote — the superOnly-without-store fallback.
async function diffWithoutDemote(
  stateStore: { load(caseId: string): Promise<InvestigationState> },
  caseId: string,
  stateBefore: InvestigationState,
): Promise<{ timelineDiff: TimelineDiff; iocsDiff: IocsDiff }> {
  const imported = await stateStore.load(caseId);
  return {
    timelineDiff: diffTimeline(stateBefore.forensicTimeline, imported.forensicTimeline),
    iocsDiff: diffIocs(stateBefore.iocs, imported.iocs),
  };
}

export function createVeloExternalIngest(deps: VeloExternalIngestDeps): VeloExternalIngest {
  const {
    options,
    store,
    importLock,
    persistEvidence,
    dispatchImport,
    resolveImportKind,
    autoTagImported,
    tagHeld,
    demoteForensicForCase,
    runStateExclusive,
    getControl,
    applyWhitelistToCase,
    applyNsrlToCase,
    resynthesizeInBackground,
  } = deps;
  // The stateStore is added at each call site, where the `options.stateStore &&` guard has
  // already narrowed it.
  // #2930: `tagHeld` grades a Watson paste's "held" rows the settle's leftover sweep meets (as the route
  // imports and the streamed settle do). The super-only branch below tags super-timeline rows directly
  // and touches no marked forensic row, so it needs no held tagger.
  const settleDeps = {
    superTimelineStore: options.superTimelineStore,
    onSuperTimeline: options.onSuperTimeline,
    onState: options.onState,
    autoTagImported,
    tagHeld,
    demoteForensicForCase,
    runStateExclusive,
  };

  // The forensic tail every artifact import shares (the map below and the streamed file, #3356): the
  // one settle, the import record, and the whitelist / NSRL passes. Runs inside the caller's section.
  async function settleForensicArtifact(
    caseId: string,
    storedName: string,
    stateBefore: InvestigationState | null,
    capDropped: ReturnType<typeof createSuperEvictionTally>,
    superOnly: boolean,
    debug: ImportDebugRecorder | undefined,
  ): Promise<{ addedEvents: number; addedIocs: number; counts?: ImportCounts }> {
    let addedEvents = 0,
      addedIocs = 0,
      counts: ImportCounts | undefined;
    // The caller's super-only branch returns first only when a super-timeline store exists; a superOnly
    // request with NO store falls through to the forensic importer and must not demote — there
    // is nowhere for a demoted row to go — so it gets no settle and no recovery. Every other case
    // is the forensic path through the one seam (routes/importSettle.ts): dual-write, tag, demote,
    // diff post-demote. No snapshot / a failed settle → WARN + recovery of this map's rows (#2890).
    const guard = !superOnly && options.stateStore ? { ...settleDeps, stateStore: options.stateStore } : null;
    const target = { caseId, storedNames: [storedName], tag: "velociraptor" };
    const settled = await settleImportOrRecover(guard, target, stateBefore, storedName);
    if (options.stateStore && stateBefore && (superOnly || settled)) {
      try {
        // The super-only branch appends to the store itself, above, and reports there; only the
        // forensic branch crosses the seam that knows what the cap dropped (#1535).
        const diffs = settled ?? (await diffWithoutDemote(options.stateStore, caseId, stateBefore));
        const { timelineDiff: tDiff, iocsDiff: iDiff } = diffs;
        const superTimelineEvicted: SuperEviction | undefined = settled
          ? capDropped.plus(settled.superTimelineEvicted)
          : undefined;
        addedEvents = tDiff.added.length;
        addedIocs = iDiff.added.length;
        const cutAtLimit = cutAtLimitFromDebug(debug);
        // #2978: the "import finished" message
        counts = { ...countsFromSettled(settled ?? diffs), ...(cutAtLimit ? { cutAtLimit } : {}) };
        // settle logs its own done line; this branch bypassed it (#1438).
        if (superOnly)
          getServerLogger().info(
            formatImportSettled({
              caseId,
              label: storedName,
              forensicAdded: addedEvents,
              forensicRemoved: tDiff.removed.length,
              superAdded: 0,
              iocsAdded: addedIocs,
            }),
            { caseId },
          );
        // Rows the cap dropped are recorded also when the import kept nothing forensic (#2816).
        const changed = addedEvents || addedIocs || tDiff.removed.length || iDiff.removed.length;
        if ((changed || cutAtLimit || superTimelineEvicted?.count) && options.importMetaStore) {
          await options.importMetaStore.record(caseId, {
            kind: "velociraptor",
            file: storedName,
            diff: tDiff,
            // #3046: the settle's real count; with no settle this is the super-only request on a
            // case with no store (one with a store returned above), so there is no count to record.
            ...(settled
              ? {
                  superTimelineAddedCount: settled.superTimelineAddedCount,
                  superTimelineAvailable: settled.superTimelineAvailable,
                }
              : { superTimelineAvailable: false }),
            superTimelineEvicted,
            iocsDiff: iDiff,
            cutAtLimit,
          });
          options.onImportMeta?.(caseId);
        }
      } catch {
        /* non-fatal */
      }
    }
    try {
      await applyWhitelistToCase(caseId);
    } catch {
      /* non-fatal */
    }
    try {
      await applyNsrlToCase(caseId);
    } catch {
      /* non-fatal */
    }
    return { addedEvents, addedIocs, ...(counts ? { counts } : {}) };
  }

  // Ingest ONE Velociraptor artifact-map JSON into a case — the shared core used by the external
  // hunt/flow import route (POST .../import-external). Mirrors collectVeloHuntOnce's rows step but is
  // self-contained for a single map (no uploads / hunt-outcome / checkpoint — those are hunt-launch
  // concerns). Routes to the forensic timeline (normal, + dual-write to the super-timeline) OR the
  // super-timeline ONLY (superOnly). `idBase` gives super-only events STABLE ids so re-importing the
  // same external hunt/flow dedups (dedupeAppend keys on id) instead of duplicating.
  async function ingestVeloArtifactMap(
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
      // The caller's recorder for this artifact (#1736). The caller owns failure (recordImportFailure);
      // this function writes the success line, since it imports without dispatchImport.
      debug?: ImportDebugRecorder;
      onEvidenceStored?: OnEvidenceStored; // #3901: an offline collection's ledger records the copy
      reuse?: ReusedEvidence; // #3901: a restart re-imports that copy instead of storing a new one
    } & AiAgentHostOptions,
  ): Promise<{ addedEvents: number; addedIocs: number; storedName: string; counts?: ImportCounts }> {
    const pipeline = preGradedPipeline(options.pipeline, options.taggerStore); // #3727
    if (!pipeline) throw new Error("AI pipeline not configured");
    opts.debug?.detected("velociraptor", { confident: true, decision: "explicit_route" }); // a row map
    // Evidence first (#1874): stored before the section, so the memory guard below can refuse the
    // import without losing the rows — see composition/veloEvidenceFirst.ts.
    const { storedName, importedAt, seq } =
      opts.reuse ?? (await persistEvidence(caseId, opts.label, mapJson));
    await opts.onEvidenceStored?.({ storedName, importedAt, seq });
    // One import writer per case: the section spans the snapshot, the merge and the diff
    // below, so no concurrent import can be counted into this artifact map's numbers.
    // See analysis/importLock.ts.
    const releaseImportLock = await importLock.acquire(
      caseId,
      evidenceSizeHint(
        opts.rows === undefined ? { bytes: utf8Bytes([mapJson]) } : { rows: opts.rows },
        EXTERNAL_REFUSAL_WORDING,
      ),
    );
    try {
      let stateBefore: InvestigationState | null = null;
      if (options.stateStore) {
        try {
          stateBefore = await options.stateStore.load(caseId);
        } catch {
          /* null */
        }
      }

      if (opts.superOnly && options.superTimelineStore) {
        const artifact = storedName.replace(/^\d+_/, "").replace(/\.(json|jsonl|ndjson|csv)$/i, "");
        // A large collection takes the batched driver (#1439): the same super-only mapping, one
        // batch at a time, tagged per batch, logged per batch — never the whole map in memory.
        const bulk = options.bulkImportSink;
        if (bulkPathApplies(bulk, mapJson)) {
          const res = await runVelociraptorBulk(
            bulk,
            caseId,
            mapJson,
            {
              label: storedName,
              idPrefix: opts.idBase,
              importedAt,
              velociraptor: {
                artifact,
                hostFallback: opts.hostFallback,
                ...knownHostIdentityOf(stateBefore),
                partlyReadArtifact: opts.partlyReadArtifact,
                aiAgentHostClients: opts.aiAgentHostClients,
              },
              minSeverity: opts.minSeverity,
              veloUrl: opts.veloUrl,
            },
            "super-only",
          );
          if (res) {
            emitImportDebug(caseId, opts.debug, "succeeded");
            resynthesizeInBackground(caseId);
            const counts = { added: 0, highCritical: 0, superAdded: res.superAppended }; // #2978
            return { addedEvents: res.superAppended, addedIocs: 0, storedName, counts };
          }
        }
        // The super-timeline is the COMPLETE record — do NOT aggregate near-identical rows (which would
        // collapse e.g. 221 collected rows to ~141), and lift the default 2000-event cap to the super
        // store's cap so a big collection isn't silently truncated.
        const parsed = parseVelociraptorJson(mapJson, {
          artifact,
          hostFallback: opts.hostFallback,
          ...knownHostIdentityOf(stateBefore), // the case's rename ledger seeds this parse too (#1495)
          aggregate: false,
          maxEvents: superTimelineCap(),
          partlyReadArtifact: opts.partlyReadArtifact,
          aiAgentHostClients: opts.aiAgentHostClients,
        });
        const floored = applySeverityFloor(parsed.events, opts.minSeverity); // honor the import floor (no-op when unset) — the forensic path floors via importVelociraptor
        // Same field set as collectVeloHuntOnce's super-only mapping (intentional parallel — the two
        // paths stay decoupled).
        const events: ForensicEvent[] = floored.map((e, i) => ({
          id: `${opts.idBase}-e${i + 1}`,
          timestamp: e.timestamp,
          description: e.description,
          severity: e.severity,
          mitreTechniques: e.mitreTechniques ?? [],
          relatedFindingIds: [],
          sourceScreenshots: [storedName],
          ...(e.artifactName ? { artifactName: e.artifactName } : {}),
          ...(e.message ? { message: e.message } : {}),
          ...(opts.veloUrl ? { veloUrl: opts.veloUrl } : {}),
          ...(e.partlyReadArtifact ? { partlyReadArtifact: e.partlyReadArtifact } : {}),
          sources: e.sources?.length ? e.sources : ["Velociraptor"],
          ...(e.asset ? { asset: e.asset } : {}),
          ...(e.path ? { path: e.path } : {}),
          ...(e.sha256 ? { sha256: e.sha256 } : {}),
          ...(e.md5 ? { md5: e.md5 } : {}),
          ...(e.fileIdentity ? { fileIdentity: e.fileIdentity } : {}), // the Amcache SHA1 + size, Autoruns signer (#2731)
          ...networkFields(e), // the addresses the named-location label reads (#4066)
        }));
        const rows = await stampAndLabelForWrite(events, options.stateStore, caseId, importedAt); // #4066
        const superAdded = await options.superTimelineStore.append(caseId, rows);
        getServerLogger().info(`[import] ${caseId} ${storedName}: done — super +${superAdded} (super-only)`, {
          caseId,
        });
        options.onSuperTimeline?.(caseId);
        await autoTagImported(caseId, events);
        // Super-only imports never touch the forensic timeline, so the forensic diff below is always 0 —
        // report the SUPER-TIMELINE count instead so "+N events" reflects what actually landed.
        emitImportDebug(caseId, opts.debug, "succeeded");
        resynthesizeInBackground(caseId);
        return {
          addedEvents: superAdded,
          addedIocs: 0,
          storedName,
          counts: { added: 0, highCritical: 0, superAdded },
        };
      }
      const capDropped = createSuperEvictionTally(); // a batched run's own cap report (#2816)
      await pipeline.importVelociraptorArtifact(caseId, mapJson, {
        onSuperEvicted: capDropped.add,
        label: storedName,
        idPrefix: `${seq}`,
        importedAt,
        minSeverity: opts.minSeverity,
        velociraptor:
          opts.hostFallback || opts.partlyReadArtifact || opts.aiAgentHostClients?.length
            ? {
                ...(opts.hostFallback ? { hostFallback: opts.hostFallback } : {}),
                ...(opts.partlyReadArtifact ? { partlyReadArtifact: opts.partlyReadArtifact } : {}),
                ...(opts.aiAgentHostClients?.length ? { aiAgentHostClients: opts.aiAgentHostClients } : {}),
              }
            : undefined,
        veloUrl: opts.veloUrl,
        debug: opts.debug,
      });

      const { addedEvents, addedIocs, counts } = await settleForensicArtifact(
        caseId,
        storedName,
        stateBefore,
        capDropped,
        !!opts.superOnly,
        opts.debug,
      );
      emitImportDebug(caseId, opts.debug, "succeeded");
      resynthesizeInBackground(caseId);
      return { addedEvents, addedIocs, storedName, ...(counts ? { counts } : {}) };
    } finally {
      releaseImportLock(); // a lock left held would wedge every later import for this case
    }
  }

  // One artifact's JSON Lines file, streamed from disk (#3356); see the interface. The section is sized
  // by the file's bytes, as a streamed upload's is, so the forensic run's memory re-check has a size.
  async function ingestVeloArtifactFile(
    caseId: string,
    path: string,
    opts: VeloArtifactFileOpts,
  ): Promise<VeloArtifactFileResult> {
    const pipeline = options.pipeline;
    if (!pipeline) throw new Error("AI pipeline not configured");
    const bulk = options.bulkImportSink;
    if (!bulk) return { refused: NO_STREAMING_SINK };
    const head = await fileStreamRefusal(path);
    if (typeof head !== "number") return head;
    opts.debug?.detected("velociraptor", { confident: true, decision: "explicit_route" });
    const importedAt = new Date().toISOString();
    const releaseImportLock = await importLock.acquire(
      caseId,
      evidenceSizeHint({ bytes: head }, OFFLINE_FILE_REFUSAL_WORDING),
    );
    try {
      let stateBefore: InvestigationState | null = null;
      if (options.stateStore) {
        try {
          stateBefore = await options.stateStore.load(caseId);
        } catch {
          /* null */
        }
      }
      const vr = { artifact: opts.artifact, hostFallback: opts.hostFallback };
      if (opts.superOnly && options.superTimelineStore) {
        // The same super-only run as the map's batched branch above, reading the file instead.
        const res = await runVelociraptorBulk(
          bulk,
          caseId,
          fileRowSource(path, head),
          {
            label: opts.label,
            idPrefix: opts.idBase,
            importedAt,
            velociraptor: { ...vr, ...knownHostIdentityOf(stateBefore) },
          },
          "super-only",
        );
        if (!res) return { refused: "could not be read as JSON Lines" };
        emitImportDebug(caseId, opts.debug, "succeeded");
        resynthesizeInBackground(caseId);
        const counts = { added: 0, highCritical: 0, superAdded: res.superAppended };
        return { addedEvents: res.superAppended, addedIocs: 0, counts };
      }
      // Forensic: the streamed upload's importer (routes/importVeloStream.ts), then the map's settle.
      // A fresh id prefix per run, as the map's evidence sequence number gives it.
      const capDropped = createSuperEvictionTally();
      await pipeline.importVelociraptorFile(caseId, path, {
        label: opts.label,
        idPrefix: `${opts.idBase}-${Date.now().toString(36)}-`,
        importedAt,
        velociraptor: vr,
        debug: opts.debug,
        onSuperEvicted: capDropped.add,
      });
      const settled = await settleForensicArtifact(
        caseId,
        opts.label,
        stateBefore,
        capDropped,
        !!opts.superOnly,
        opts.debug,
      );
      emitImportDebug(caseId, opts.debug, "succeeded");
      resynthesizeInBackground(caseId);
      return settled;
    } finally {
      releaseImportLock(); // a lock left held would wedge every later import for this case
    }
  }

  // Import ONLY a hunt/flow's uploaded report files (e.g. THOR), skipping rows entirely — used when
  // the analyst pastes the Velociraptor GUI's "Uploaded Files" tab URL specifically (ref.isUploadsUrl).
  // Mirrors collectVeloHuntOnce's uploads step (same resolveImportKind + dispatchImport chain) but
  // standalone, with ONE before/after diff across every uploaded file instead of hunt-job bookkeeping.
  async function ingestVeloUploads(
    caseId: string,
    uploads: HuntUpload[],
    opts: { minSeverity?: Severity; label: string },
  ): Promise<VeloUploadsOutcome> {
    const pipeline = options.pipeline;
    if (!pipeline) throw new Error("AI pipeline not configured");
    // Evidence first (#1874): every upload that will import is stored before the section, so the
    // memory guard below can refuse without losing a file — see composition/veloEvidenceFirst.ts.
    // CSV/log are themselves an LLM call — respect the per-case AI toggle exactly like every other
    // import path; with AI off they are skipped, never stored as evidence that never analyzes.
    const plan = await planUploads(uploads, {
      resolveImportKind,
      aiEnabled: async () => (await getControl(caseId)).enabled,
      logLine,
    });
    const skipped = [...plan.skipped];
    const stored = await storeUploads(persistEvidence, caseId, plan.planned, ({ up, debug }, e) => {
      // No failure ring on this path: the upload is skipped and logged, so its line is written here.
      emitImportDebug(caseId, debug, "failed");
      logLine(`[velociraptor] uploads-only import failed (${up.name}): ${(e as Error).message}`);
      skipped.push(up.name);
    });
    // One import writer per case: the section spans the snapshot, the merge and the diff
    // below, so no concurrent import can be counted into these uploads' numbers.
    // See analysis/importLock.ts.
    const releaseImportLock = await importLock.acquire(
      caseId,
      evidenceSizeHint({ bytes: utf8Bytes(stored.map((u) => u.up.content)) }, EXTERNAL_REFUSAL_WORDING),
    );
    try {
      let stateBefore: InvestigationState | null = null;
      if (options.stateStore) {
        try {
          stateBefore = await options.stateStore.load(caseId);
        } catch {
          /* null */
        }
      }

      const imported: string[] = [];
      const importedKinds: Array<{ file: string; kind: string; debug: ImportDebugRecorder }> = []; // #1824
      let lastStoredName: string | undefined;
      const storedNames: string[] = []; // every dispatched upload's own stored name (#2890)
      const capDropped = createSuperEvictionTally(); // the uploads' batched runs, for the one record (#2831)
      for (const { up, kind, debug, storedName, importedAt, seq } of stored) {
        if (await aiGateClosed(kind, getControl, caseId)) {
          skipped.push(up.name); // AI was turned off while this import waited its turn
          continue;
        }
        try {
          lastStoredName = storedName;
          storedNames.push(storedName);
          await dispatchImport(kind, caseId, up.content, {
            label: storedName,
            idPrefix: `${seq}`,
            importedAt,
            minSeverity: opts.minSeverity,
            superEvictions: capDropped,
            debug,
            fromVelociraptor: true,
          });
          imported.push(up.name);
          importedKinds.push({ file: up.name, kind, debug }); // only a file that actually imported
          logSiemFallback(caseId, up.name, kind, debug);
        } catch (e) {
          // No failure ring on this path: the upload is skipped and logged, so its line is written here.
          emitImportDebug(caseId, debug, "failed");
          logLine(`[velociraptor] uploads-only import failed (${up.name}): ${(e as Error).message}`);
          skipped.push(up.name);
        }
      }

      let addedEvents = 0,
        addedIocs = 0,
        counts: ImportCounts | undefined;
      if (imported.length && options.stateStore) {
        // No snapshot / a failed settle → WARN + recovery of EVERY upload's rows (#2890): each
        // carries its own stored name, and the settle is labelled with the last one only.
        const guard = { ...settleDeps, stateStore: options.stateStore };
        const target = { caseId, storedNames, tag: "velociraptor" };
        const settled = await settleImportOrRecover(guard, target, stateBefore, lastStoredName);
        if (settled)
          try {
            const { timelineDiff: tDiff, iocsDiff: iDiff } = settled;
            addedEvents = tDiff.added.length;
            addedIocs = iDiff.added.length;
            const cutAtLimit = importedKinds.reduce((n, k) => n + (cutAtLimitFromDebug(k.debug) ?? 0), 0);
            counts = { ...countsFromSettled(settled), ...(cutAtLimit ? { cutAtLimit } : {}) }; // #2978
            // Rows a batched run's cap passes dropped are recorded also when nothing forensic changed.
            const changed = addedEvents || addedIocs || tDiff.removed.length || iDiff.removed.length;
            const told = changed || cutAtLimit || capDropped.plus(undefined)?.count;
            if (told && options.importMetaStore && lastStoredName) {
              await options.importMetaStore.record(caseId, {
                kind: "velociraptor",
                file: lastStoredName,
                diff: tDiff,
                superTimelineAddedCount: settled.superTimelineAddedCount,
                superTimelineAvailable: settled.superTimelineAvailable, // #3045
                superTimelineEvicted: capDropped.plus(settled.superTimelineEvicted),
                iocsDiff: iDiff,
                cutAtLimit,
              });
              options.onImportMeta?.(caseId);
            }
          } catch {
            /* non-fatal */
          }
        try {
          await applyWhitelistToCase(caseId);
        } catch {
          /* non-fatal */
        }
        try {
          await applyNsrlToCase(caseId);
        } catch {
          /* non-fatal */
        }
        resynthesizeInBackground(caseId);
      }
      return {
        addedEvents,
        addedIocs,
        imported,
        skipped,
        ...(counts ? { counts } : {}),
        ...siemFallbackNotes(importedKinds),
      };
    } finally {
      releaseImportLock(); // a lock left held would wedge every later import for this case
    }
  }

  // #1920: both reserve the case against an archive before their first evidence write and release
  // once settled; while an archive holds the case they are refused before anything is written.
  // An archived case is refused too, so nothing lands in the archived folder after its zip.
  const statusOf = statusFromStore(store);
  return {
    ingestVeloArtifactMap: (caseId, ...rest) =>
      withIngestAdmission(store.casesRoot, caseId, () => ingestVeloArtifactMap(caseId, ...rest), statusOf),
    ingestVeloArtifactFile: (caseId, ...rest) =>
      withIngestAdmission(store.casesRoot, caseId, () => ingestVeloArtifactFile(caseId, ...rest), statusOf),
    ingestVeloUploads: (caseId, uploads, opts) =>
      notifyUploadsImport(
        createCaseNotifier(options), // #2978: an uploads-only import's "import finished" message
        caseId,
        opts.label,
        withIngestAdmission(
          store.casesRoot,
          caseId,
          () => ingestVeloUploads(caseId, uploads, opts),
          statusOf,
        ),
        options, // #3366: and its one "import" activity entry
      ),
  };
}
