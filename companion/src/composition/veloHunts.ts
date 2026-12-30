/**
 * The Velociraptor hunt lifecycle: status polling, collect coalescing, the collect itself, and the
 * two standalone ingest paths for hunts the Companion did not launch. Lifted out of createApp by
 * #416 — the block the issue called out as the riskiest, because a mistake here fails silently.
 * Its timer behaviour is pinned by tests/server/timerLifecycle.test.ts.
 *
 * TWO INDEPENDENT CLOCKS, and they are not redundant:
 *   the FIXED-DELAY auto-collect timer, armed at launch for the analyst's chosen wait, and
 *   the STATUS POLLER, which every ~30s asks Velociraptor what the hunt is actually doing.
 * The poller is what makes a hunt stopped or deleted in the Velociraptor GUI collect promptly
 * instead of waiting out a 4-hour delay — and, because it is resumed from disk at startup, it also
 * self-heals the fixed-delay timer that a restart destroyed.
 *
 * `collectingNow` IS THE AUTHORITY ON WHAT IS RUNNING, not the persisted status. A status of
 * "collecting" on disk only means SOME process once started a collect; if that process died
 * mid-collect the status stays "collecting" forever, and honouring it would brick every later
 * "Collect now" for that hunt, permanently and silently. So in-flight state is in memory by design.
 *
 * COALESCE, NEVER DROP (#195). A collect re-reads the hunt's COMPLETE current result set, so N
 * requests arriving mid-collect all want the same thing — they collapse into exactly one follow-up
 * pass. But that pass must happen: this used to be a bare "already collecting → return", so a
 * second collect arriving in the tail of the first was discarded behind a `202 {accepted:true}`,
 * and the hunt's resultRows froze at the previous value forever. It read as flake; it was a drop.
 */
import type { CaseStore } from "../storage/caseStore.js";
import type { DemoteOptions, TagOutcome } from "../analysis/gradeMark.js";
import { CaseKeyedMap } from "../storage/caseKeyedState.js";
import { runInCaseScope } from "../storage/caseIncarnation.js";
import type { AppOptions } from "./appOptions.js";
import type { ImportBase, RouteContext } from "../routes/context.js";
import type { ImportDebugRecorder } from "../analysis/importDebug.js";
import { emitImportDebug, logSiemFallback } from "../routes/importDebugEmit.js";
import type { AiControl } from "../analysis/aiControl.js";
import {
  collectWarnings,
  superOnlyHunt,
  type SuperCappedArtifact,
  type VeloHuntJobView,
} from "../analysis/veloHuntStore.js";
import { isHuntStoppedEarly } from "../integrations/velociraptor/huntStatusPoller.js";
import { readHuntCoverage } from "../integrations/velociraptor/huntReachedClients.js";
import { inventorySignature } from "../analysis/collectionInventory.js";
import { truncatedRecord } from "../analysis/veloKeptSpan.js";
import { ScopeStore } from "../analysis/scope.js";
import { readInIncidentWindow, readScope } from "../integrations/velociraptor/veloWindowReread.js";
import type { NewestOrder } from "../integrations/velociraptor/veloNewestRead.js";
import { createVeloHuntStatusTimers, type VeloHuntStatusTimers } from "./veloHuntStatusTimers.js";
import { recordDeployKeepingReports } from "../analysis/huntReportedRunStore.js";
import * as rec from "./veloHuntRecovery.js";
import { loadHuntHolds } from "../analysis/veloSourceHolds.js";
import { createHuntCollectAdmission } from "./veloHuntAdmission.js";
import { unavailableServerClients } from "./serverSetClients.js";
import { createTickVelo, huntPassCurrent } from "./veloCaseClient.js";
import type { HuntUpload, SkippedArtifact } from "../integrations/velociraptor/velociraptorApi.js";
import { maxEventsDefault } from "../analysis/siemImport.js";
import { diffTimeline } from "../analysis/timelineDiff.js";
import { resolveForensicMinSeverity } from "../analysis/forensicGate.js";
import { withOverCapRows } from "../analysis/importOverCapScope.js";
import { createHuntEventBudget, huntImportPipeline } from "./huntEventBudget.js";
import { midFailureMessage, notImportedRecords, settleHuntCollect, settleWarning } from "./veloHuntSettle.js";
import { createHuntEvictions } from "./veloHuntSettle.js"; // what the cap dropped, per collect (#2831)
import { fillOutcome, HUNT_OUTCOME_MAX_DEFAULT, type HuntDeployInput } from "../analysis/huntOutcomes.js";
import {
  buildHuntRunSnapshot,
  mergeHuntRunSnapshots,
  diffHuntRuns,
  findHuntRunRecord,
  upsertHuntRunRecord,
  type HuntRunDiff,
  type HuntRunSnapshot,
} from "../analysis/huntRunDiff.js";
import type { InvestigationState, ForensicEvent } from "../analysis/stateTypes.js";
import type { ImportLock } from "../analysis/importLock.js";
import type { RegisteredJob } from "../analysis/jobManager.js";
import { logLine } from "../logging/serverLogger.js";
import { mkdtemp, writeFile, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import * as ev from "./veloEvidenceFirst.js"; // store evidence before the import section (#1874)
import { collectFailed, completeness, ownOutcome, regradeAfterCollect } from "./veloHuntCompleteness.js";
import { createSuperShareLedger, importSuperOnlyArtifact, scopeTagOf } from "./veloSuperShare.js";
import { isSuperCapUnlimited, superTimelineCap } from "../analysis/superTimelineCap.js";
import { notifyHuntCollect } from "./veloImportNotify.js";
import { startVeloTempArtifactSweep, type VeloTempArtifactSweep } from "./veloTempArtifactSweep.js";

export interface VeloHuntsDeps {
  store: CaseStore;
  options: AppOptions;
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
  tagHeld?: (caseId: string, added: ForensicEvent[]) => Promise<TagOutcome>; // #2930: settle + recovery
  demoteForensicForCase: (caseId: string, opts?: DemoteOptions) => Promise<InvestigationState>;
  getControl: (caseId: string) => Promise<AiControl>;
  pushImportCheckpoint: RouteContext["pushImportCheckpoint"];
  resynthesizeInBackground: (caseId: string) => void;
  markConclusionsOutOfDate?: (caseId: string, reason: string) => Promise<void>; // #1599: no run of its own
  /** The diagnostics ring + FAILED log line (#1438); a collect that dies is otherwise only a job status. */
  recordImportFailure?: RouteContext["recordImportFailure"]; // takes the attempt's recorder (#1736)
}

// #3777: resumeVeloHuntStatusPollsForCase — the reopen route re-arms the case's hunt polls.
export interface VeloHunts extends Pick<VeloHuntStatusTimers, "resumeVeloHuntStatusPollsForCase"> {
  /** Fixed-delay auto-collect timers, keyed by hunt id. The launch route arms them. */
  readonly veloHuntTimers: CaseKeyedMap<NodeJS.Timeout>; // (caseId, timer, huntId) — #1866
  /** Start a collect in the background; says synchronously whether it started or was queued. */
  startVeloHuntCollect(caseId: string, huntId: string): "started" | "queued";
  /**
   * The case's hunt jobs as the dashboard reads them: the persisted records, plus `collectActive` on
   * every job, whatever its status (#1662). That flag comes from the in-flight map, the only authority
   * (see the file header) — the persisted status is not: a dead process leaves "collecting" forever
   * (#770), and a re-collect says "imported" both before its first write and after its last one.
   */
  listVeloHuntJobViews(caseId: string): Promise<VeloHuntJobView[]>;
  /** Cancel every pending collect and status-poll timer of one case (its server set changed). */
  cancelVeloHuntTimersForCase(caseId: string): void;
  /** Cancel one hunt's pending collect and status-poll timers (the analyst cancelled it). */
  stopVeloHuntTimers(caseId: string, huntId: string): void;
  scheduleVeloHuntStatusPoll(caseId: string, huntId: string): void;
  pollVeloHuntStatus(caseId: string, huntId: string): Promise<void>;
  stopVeloHuntStatusPoll(caseId: string, huntId: string): void;
  /** Re-arm status polling for every non-terminal hunt across all cases (server restart). */
  resumeVeloHuntStatusPolls(opts?: { startup?: boolean }): Promise<void>;
  /**
   * Record a deployed hunt in the per-case hunting feedback-loop ledger (#157). Never throws.
   * The two ingest paths for hunts the Companion did NOT launch live in
   * composition/veloExternalIngest.ts — see that file for why they are not here.
   */
  recordHuntDeploy(caseId: string, input: HuntDeployInput): Promise<void>;
  readonly veloTempArtifactSweep?: VeloTempArtifactSweep; // #3334: off unless the setting is 1; stop() at shutdown
}

export function createVeloHunts(deps: VeloHuntsDeps): VeloHunts {
  const {
    store,
    options,
    importLock,
    persistEvidence,
    dispatchImport,
    resolveImportKind,
    autoTagImported,
    tagHeld,
    demoteForensicForCase,
    runStateExclusive,
    getControl,
    pushImportCheckpoint,
    resynthesizeInBackground,
    recordImportFailure,
  } = deps;

  // In-memory auto-collect timers, keyed by HUNT id (globally unique) so concurrent hunts each get
  // their own. Lost on a server restart, but the jobs are persisted (veloHuntStore) and the resume
  // re-arms each from its stored collectAt (#3887, veloHuntStatusTimers.ts). .unref() so a pending
  // timer never blocks exit.
  const veloHuntTimers = new CaseKeyedMap<NodeJS.Timeout>(() => store.casesRoot, clearTimeout); // #1866
  // In-flight collects, keyed (caseId, huntId); claimed synchronously before any await — closes the race
  // between the fixed-delay timer, the status poller and "Collect now" all collecting one hunt at once.
  const collectingNow = new CaseKeyedMap<{ rerun: boolean }>(() => store.casesRoot); // #1866: + generation

  // ── The case's import slot ───────────────────────────────────────────────────────────────────
  // A collect writes to the same forensic timeline the dashboard's imports write to, and reports
  // "+N events" as a DIFF of that timeline — so an import running alongside it lands inside the
  // collect's numbers and inside its undo checkpoint (undoing the collect would then revert that
  // import too). The job queue already serializes imports at one per case; take the same slot here
  // so a collect and an import can never overlap, and snapshot only once it is held.
  //
  // Claim it AFTER the result fetches and release it after the diff: the slot covers the writes,
  // not the minutes of network reads that precede them, so a collect of a big hunt does not block
  // the analyst's own imports while it downloads.
  //
  // Returns null when no jobManager is wired (minimal wirings/tests) or when the registration was
  // dropped before it ever ran. The collect then proceeds without the slot — never without the lock,
  // which is the one that guarantees exclusivity.
  async function claimImportSlot(caseId: string, detail: string): Promise<RegisteredJob | null> {
    const jobManager = options.jobManager;
    if (!jobManager) return null;
    const job = jobManager.register({ caseId, kind: "import", label: detail, detail, resumable: false });
    try {
      await job.durable;
      await job.ready;
      return job;
    } catch (err) {
      logLine(`[velociraptor] import slot not granted (${detail}): ${(err as Error).message}`);
      return null; // terminal already — nothing left to finish
    }
  }

  // Always called from a `finally`: a stranded slot would block EVERY later import for the case.
  async function releaseImportSlot(job: RegisteredJob | null): Promise<void> {
    if (!job) return;
    try {
      await options.jobManager?.finish(job.jobId);
    } catch (err) {
      logLine(`[velociraptor] releasing the import slot failed: ${(err as Error).message}`);
    }
  }

  // The status poller's timers — composition/veloHuntStatusTimers.ts. Split out when this file hit
  // the 800-line ceiling; `startVeloHuntCollect` is injected because the collect stops the poll when
  // it starts, so the dependency runs both ways and only one direction can be a module import.
  const statusTimers = createVeloHuntStatusTimers({
    store,
    options,
    startVeloHuntCollect: (c, h) => startVeloHuntCollect(c, h),
    isCollecting: (c, h) => collectingNow.has(c, h), // #2403
    settleInterrupted: (c, h, uploadFiles, batchId) =>
      rec.settleInterruptedHuntRows(deps, c, h, { uploadFiles, batchId }),
    importLock, // #2851 review: imports into a case wait for its start-up recovery
    collectTimers: veloHuntTimers, // #3887: resume re-arms the fixed-delay collect from collectAt
  });
  const { scheduleVeloHuntStatusPoll, stopVeloHuntStatusPoll, stopVeloHuntStatusPollsForCase } = statusTimers;
  const servers = () => options.serverClients ?? unavailableServerClients;
  const collectVelo = createTickVelo(servers, logLine, "velo-hunt");
  // The case's set did not resolve (collectVelo logged why, once). A hunt still waiting to be collected
  // keeps a collect armed on the status-poll cadence, so it runs once the set is fixed.
  async function rearmCollect(caseId: string, huntId: string): Promise<void> {
    const job = await options.veloHuntStore?.get(caseId, huntId).catch(() => null);
    if (!job || !["running", "unreachable", "collecting"].includes(job.status)) return;
    const pending = veloHuntTimers.get(caseId, huntId);
    if (pending) clearTimeout(pending);
    const seconds = Math.min(300, Math.max(5, Number(process.env.DFIR_VELO_HUNT_POLL_S) || 30));
    const retry = () => void startVeloHuntCollect(caseId, huntId);
    const timer = runInCaseScope(store.casesRoot, caseId, () => setTimeout(retry, seconds * 1000));
    timer.unref?.();
    veloHuntTimers.set(caseId, timer, huntId);
  }
  const admittedCollect = createHuntCollectAdmission(store, logLine, scheduleVeloHuntStatusPoll);

  // Collect a bundle hunt and import it the SAME way a manual import works. Ingests BOTH the result
  // ROWS (the {"Artifact.Name":[rows]} artifact-map the Velociraptor importer consumes) AND any
  // uploaded JSON reports (e.g. THOR/Hayabusa via Generic.Scanner.ThorZIP) — for those the rows don't
  // matter, the uploaded JSON does; it's detected + dispatched to the right importer. Honors the run's
  // minSeverity floor, records ONE combined import-meta diff, then synthesizes. Never throws (timer).
  //
  // ONE pass. Concurrency is owned by startVeloHuntCollect — call that, not this.
  async function collectVeloHuntOnce(caseId: string, huntId: string): Promise<void> {
    const huntStore = options.veloHuntStore;
    const pipeline = huntImportPipeline(options); // the tagger grades before the cut (#3727)
    if (!huntStore || !pipeline) return;
    const client = collectVelo(caseId); // the case's own server set, resolved per collect
    if (!client) return rearmCollect(caseId, huntId);
    const current = huntPassCurrent(servers, huntStore, caseId, huntId); // false once the set changes
    const pending = veloHuntTimers.get(caseId, huntId);
    if (pending) {
      clearTimeout(pending);
      veloHuntTimers.delete(caseId, huntId);
    }
    stopVeloHuntStatusPoll(caseId, huntId); // an import is starting — it now owns this job's status

    let job = await huntStore.get(caseId, huntId);
    if (!job || job.status === "cancelled") return; // the analyst cancelled it: never collected again
    const before = job; // what the inventory said before this collect
    // NOTE: a persisted status of "collecting" is deliberately NOT treated as "in flight" — see the
    // file header. The authority on what is actually running now is `collectingNow`.
    // Both held from just before the first write until the diff is recorded; released in the
    // `finally`. Acquire order is slot-then-lock everywhere, so the two can never deadlock.
    let importSlot: RegisteredJob | null = null;
    let releaseImportLock: (() => void) | null = null;
    let inFlight: ImportDebugRecorder | undefined; // the artifact import attempt in progress (#1736)
    // Scratch dir for streaming each artifact's rows to disk as they're fetched, instead of holding
    // every artifact of a hunt in memory at once (see the streaming note at step 1 below). Removed in
    // the `finally` regardless of where this pass stops.
    let scratchDir: string | null = null;
    try {
      // A last live check before the rows, for every entry point: was the hunt stopped before its expiry,
      // and how many clients did it reach (#1612)? A failed read leaves coverage unknown: nothing settles.
      const { live, reachedClients } = await readHuntCoverage(client, job.huntId); // + who finished (#1625)
      if (!(await current())) return; // the set changed during the read: the hunt was forgotten
      const stoppedEarly = job.stoppedEarly === true || isHuntStoppedEarly(live, Date.now());
      job = {
        ...job,
        status: "collecting",
        collectPhase: "fetching",
        collectRows: undefined,
        clientCounts: live?.clients,
        reachedClients,
        ...(stoppedEarly ? { stoppedEarly: true } : {}),
      };
      // Conditional, not a blind upsert: a cancel that landed during the coverage read wins (veloHuntCancel).
      let cancelled = false;
      const toWrite = job;
      await huntStore.update(caseId, huntId, (cur) => {
        cancelled = cur.status === "cancelled";
        return cancelled ? null : toWrite;
      });
      if (cancelled) return;
      options.onVeloHunt?.(caseId);
      const minSeverity = job.minSeverity;

      let importedAny = false;
      let lastFile: string | undefined;
      // Assigned below, once the import slot is held — see claimImportSlot. It is the state this
      // collect's combined import-meta diff and its single pre-collection undo checkpoint (#76) are
      // measured against, so it must be read after the last foreign write can have landed.
      let stateBefore: InvestigationState | null = null;
      // Rows appended to the super-timeline by this collect, from BOTH paths: a super-only bundle
      // appends directly, everything else is dual-written from the forensic diff below. Reported on
      // import-meta so the cockpit card can cross-check "+N forensic" against it — the mismatch that
      // exposed a mis-attributed count on the /import path was invisible here for want of this number.
      let superTimelineAddedCount = 0;
      // What the super-timeline's cap dropped across EVERY append this hunt made (#1535) — a hunt
      // writes one evidence file per artifact and reports one import card for the collection.
      const capDropped = createHuntEvictions();

      // A bundle flagged superTimelineOnly (the built-in super-timeline-triage) collects raw host
      // artifacts (MFT/USN/Prefetch) whose only purpose is the super-timeline — routing them through the
      // normal Velociraptor importer would flood the forensic timeline + IOC list, defeating the point.
      // So for such a bundle we PARSE the rows (no mergeDelta) and append straight to the super-timeline.
      const bundle = job.bundleId ? await options.artifactBundleStore?.get(job.bundleId) : null;
      const superOnly = superOnlyHunt(job, bundle?.superTimelineOnly) && !!options.superTimelineStore;

      // 1) Result ROWS → the Velociraptor importer (detections + telemetry). Resilient: an artifact whose
      // output is too large to fetch is skipped (logged), not fatal — the rest still import, and its uploaded
      // JSON (if any) is still picked up in step 2. For a suggested fleet hunt the single Custom.Hunt
      // artifact stores rows under named sources (Pivot0…); map them so collect reads `artifact/source` (else
      // 0 rows → false "no evidence", #157).
      //
      // STREAMED, not buffered: fetching every artifact into one map and JSON.stringify-ing it held a big
      // hunt's rows twice in the heap and took the server down with no crash trace. So this loops per
      // artifact (not huntResultsByArtifact(), which returns one map) and writes each artifact's rows to a
      // scratch file as they arrive — at most one artifact's rows are live at once, here and in step 3. A
      // cut-short read is re-read once inside the incident window when one is known (#1969), else newest-
      // first by the artifact's own time (#1983).
      const caseScope = await new ScopeStore(store).load(caseId).catch(() => null);
      const sourcesByArtifact =
        job.sources?.length && job.artifacts.length === 1 ? { [job.artifacts[0]]: job.sources } : undefined;
      scratchDir = await mkdtemp(path.join(tmpdir(), "dfir-velo-hunt-"));
      const artifactFiles: { name: string; file: string; rows: number }[] = [];
      const snapshotFragments: HuntRunSnapshot[] = [];
      const skipped: SkippedArtifact[] = [];
      const cutShort: ReturnType<typeof truncatedRecord>[] = []; // TruncatedArtifact
      const unread: { name: string; rows: number }[] = []; // source list unknown — never "empty" (#1635)
      let totalRows = 0;
      const holds = await loadHuntHolds(store, caseId, job.huntId, superOnly); // size limits (#2753)
      for (const artifact of job.artifacts) {
        const name = String(artifact ?? "").trim();
        let rows: unknown[];
        try {
          // huntArtifactRows, not huntResults: a multi-source artifact's bare-name read is empty and
          // SILENT (see artifactRefs.ts), landing in `emptyArtifacts` as "found nothing on every host".
          const [srcs, hunt] = [sourcesByArtifact?.[name] ?? [], job.huntId];
          const read = (where?: string, order?: NewestOrder) =>
            client.huntArtifactRows(hunt, name, srcs, where, true, order);
          const scope = readScope(job.timeScope, caseScope, name); // scoped at source / window / none
          const res = await readInIncidentWindow(read, name, job.filters?.[name], scope, logLine);
          rows = res.rows;
          if (res.truncated || res.window || res.order || res.rereadDeclined)
            cutShort.push(truncatedRecord(name, rows, res.total, res));
          if (res.sourcesUnknown) unread.push({ name, rows: rows.length });
        } catch (e) {
          // oversized / slow / failed / invalid name — keep going so the rest of the bundle still
          // imports; logged + persisted below so a silent per-artifact failure doesn't read as "only
          // one artifact collected" with no way to tell why.
          skipped.push({ name: name || artifact, error: (e as Error).message });
          continue;
        }
        if (!rows.length) continue;
        // NOT wrapped in the try/catch above: a Velociraptor fetch failure is resilient-by-design, but a
        // failure writing the scratch file (e.g. a full disk) is a local persistence bug, a different
        // class of problem — let it fail the whole collect pass instead of silently reporting success on
        // rows that were never actually persisted anywhere.
        totalRows += await holds.note(name, rows); // rows it imports: a held artifact adds none (#2753)
        snapshotFragments.push(buildHuntRunSnapshot({ [name]: rows })); // small capped key/host strings only — the rows themselves are never retained
        const file = path.join(scratchDir, `${artifactFiles.length}_${name}.json`);
        await writeFile(file, JSON.stringify({ [name]: rows }), "utf8");
        artifactFiles.push({ name, file, rows: rows.length });
      }
      // 2) Uploaded JSON reports (e.g. THOR/Hayabusa). READ here, IMPORTED further down: every read
      // this collect needs must finish before it takes the import slot, so the slot covers only the
      // writes. Best-effort: a wrong upload VQL for the server version must not break the rows import
      // (set DFIR_VELOCIRAPTOR_UPLOAD_VQL).
      let uploads: HuntUpload[] = [];
      try {
        if (job.uploadPolicy !== "external") uploads = await client.huntUploads(job.huntId); // manifest-only run: never read (#2690)
      } catch (e) {
        logLine(
          `[velociraptor] hunt uploads read failed (override DFIR_VELOCIRAPTOR_UPLOAD_VQL?): ${(e as Error).message}`,
        );
      }
      uploads = await holds.uploads(uploads); // an uploaded report over a size limit is held like an artifact
      skipped.push(...holds.skippedRecords()); // held over a size limit: saved in drop/_held/ (#2755)
      for (const w of collectWarnings(job.huntId, skipped, cutShort, unread, !!job.timeScope)) logLine(w);
      let done = completeness(skipped, cutShort, unread); // final: on the job BEFORE the seam grades (#2670)
      // The artifacts that returned NEITHER rows nor an error — not a failure (they simply had nothing
      // to report), but worth distinguishing from `skipped` so "N artifacts collected, M had no findings,
      // K failed to collect" is fully accounted for instead of a bare "+X events" that reads as one artifact.
      const skippedNames = new Set([...skipped, ...unread].map((s) => s.name)); // unread: silence unproven
      const producedNames = new Set(artifactFiles.map((a) => a.name));
      const emptyArtifacts = job.artifacts.filter((a) => !producedNames.has(a) && !skippedNames.has(a));

      if (!(await current())) return; // the set changed during the download: nothing lands, nothing re-arms
      // Evidence first (#1874): store every artifact and upload BEFORE the import section, so the
      // memory guard can refuse the import below without losing a row — see veloEvidenceFirst.ts.
      const evidence = await ev.storeHuntEvidence(
        { persistEvidence, resolveImportKind, getControl, recordImportFailure, logLine },
        { caseId, huntId: job.huntId, artifacts: artifactFiles, totalRows, uploads, superOnly },
        (d) => (inFlight = d), // a failure storing an artifact is that artifact's failure (#1736)
      );

      // Everything below WRITES to the case. Take the queue slot, then the import lock — that order,
      // always (see analysis/importLock.ts). The slot keeps the collect visible as work and stops it
      // starting while an import runs; the lock is what actually guarantees one writer, including
      // against the paths that never queue at all (/push, MCP, the Velociraptor monitors).
      // The reads are done and the writes have not started: this collect is now waiting its turn.
      // Published BEFORE the await, because the wait is the part the analyst cannot otherwise see —
      // on a busy case it is minutes of a card that says nothing at all (#770).
      if (!(await current())) return; // the set changed while the evidence was stored
      job = { ...job, collectPhase: "queued", collectRows: totalRows, ...done };
      await huntStore.upsert(caseId, job);
      options.onVeloHunt?.(caseId);
      importSlot = await claimImportSlot(
        caseId,
        `velociraptor: hunt ${job.huntId} (${totalRows} row(s), ${evidence.uploads.length} upload(s))`,
      );
      // Sized: the memory guard may refuse here — the pass fails with its message on the hunt card.
      releaseImportLock = await importLock.acquire(caseId, evidence.hint);
      if (!(await current())) return; // the set changed while this pass waited its turn
      job = { ...job, collectPhase: "importing", ...rec.importingMarks(evidence.uploads) }; // #2852, #2888
      await huntStore.upsert(caseId, job);
      options.onVeloHunt?.(caseId);
      if (options.stateStore) {
        try {
          stateBefore = await options.stateStore.load(caseId);
        } catch {
          /* keep null */
        }
      }

      // 3) Result ROWS → the importer, one artifact at a time — mirrors step 4's uploads loop below,
      // and keeps the same at-most-one-artifact-in-memory bound on the way back in: each artifact is
      // read from its scratch file, imported, and released before the next is read.
      const jobHuntId = job.huntId; // hoisted so later closures don't re-narrow the reassignable `job`
      const veloUrl = job.guiUrl || client.huntGuiUrlFor(jobHuntId); // GUI deep-link every event shares
      // One DFIR_MAX_EVENTS budget across the whole hunt, charged only with the rows the forensic gate
      // will keep; once spent, the remaining artifacts import Medium and above only (huntEventBudget.ts).
      const eventBudget = createHuntEventBudget(maxEventsDefault());
      const gateMin = resolveForensicMinSeverity(
        options.forensicGateControlStore
          ? (await options.forensicGateControlStore.load(caseId).catch(() => undefined))?.minSeverity
          : undefined,
        process.env.DFIR_FORENSIC_MIN_SEVERITY,
      );
      let budgetBaseline = options.stateStore ? stateBefore : null;
      let budgetExhaustedLogged = false;
      // A super-only bundle shares one DFIR_SUPERTIMELINE_MAX across its artifacts, by row count (#1982).
      const superCap = superTimelineCap();
      const superShare = createSuperShareLedger(
        holds.importable(evidence.artifacts).map((a) => a.rows),
        superCap,
      );
      const superCapped: SuperCappedArtifact[] = [];
      // Per-artifact progress on the import job (#1428), so a slow import and a stuck one no longer
      // look the same "running" in the popover: the job engine turns these into a rate and an ETA,
      // and the log line is the same signal for whoever is tailing the session log.
      const reportArtifactProgress = (done: number, detail: string): void => {
        if (importSlot) options.jobManager?.progress(importSlot.jobId, done, artifactFiles.length, detail);
      };
      const importable = holds.importable(evidence.artifacts);
      const importedNames: string[] = []; // artifacts whose import returned: they are in the case
      let midFailure: { index: number; err: unknown } | undefined;
      for (const [index, stored] of importable.entries()) {
        const { name, file, rows: rowCount, storedName, importedAt, seq, debug } = stored;
        const partly = unread.some((u) => u.name === name) ? name : undefined; // stamps every row (#1651)
        const step = `artifact ${index + 1}/${artifactFiles.length} · ${name} (${rowCount} rows)`;
        reportArtifactProgress(index, step);
        logLine(`[velociraptor] hunt ${job.huntId}: importing ${step}`);
        inFlight = debug; // this artifact's recorder, made when it was stored (#1736)
        try {
          const json = await readFile(file, "utf8"); // stored as evidence above; read again, one at a time
          options.onAiStatus?.(caseId, {
            status: "analyzing",
            phase: "extracting",
            at: importedAt,
            detail: `importing Velociraptor hunt ${job.huntId} artifact ${name}`,
          });
          if (superOnly) {
            const r = await importSuperOnlyArtifact(
              { ...options, superTimelineStore: options.superTimelineStore!, autoTagImported },
              {
                caseId,
                huntId: jobHuntId,
                name,
                json,
                rows: rowCount,
                storedName,
                importedAt,
                minSeverity,
                veloUrl,
                partly,
                limit: superShare.limit(index),
                cap: superCap,
                scopeTag: scopeTagOf(cutShort.find((c) => c.name === name)),
              },
            );
            superShare.charge(r.offered);
            superTimelineAddedCount += r.added;
            if (r.evicted) capDropped.add(r.evicted);
            if (r.capped) superCapped.push(r.capped);
            if (r.imported) importedNames.push(name); // success even though nothing hit the forensic timeline
          } else {
            if (eventBudget.exhausted && !budgetExhaustedLogged) {
              budgetExhaustedLogged = true;
              logLine(
                `[velociraptor] hunt ${job.huntId}: hunt-wide event cap (${maxEventsDefault()}) reached — remaining artifacts import Medium and above only; their other rows are ${isSuperCapUnlimited(superTimelineCap()) ? "in the super-timeline only" : "persisted as evidence"} (raise DFIR_MAX_EVENTS to lift it)`,
              );
            }
            const importArtifact = () =>
              pipeline.importVelociraptorArtifact(caseId, json, {
                label: storedName,
                idPrefix: `${seq}`,
                importedAt,
                minSeverity,
                veloUrl,
                velociraptor: { ...eventBudget.nextImport(), partlyReadArtifact: partly },
                debug,
                // A batched artifact's own cap report (#2816), counted once for the collect (#2831).
                onRunEvicted: capDropped.addRun,
              });
            // #4384: once the budget is spent, the rows under its floor are over the hunt's row limit too.
            await withOverCapRows(importArtifact, { debug, belowFloor: eventBudget.exhausted });
            importedNames.push(name);
            if (options.stateStore && budgetBaseline) {
              try {
                const afterState = await options.stateStore.load(caseId);
                eventBudget.charge(
                  diffTimeline(budgetBaseline.forensicTimeline, afterState.forensicTimeline).added,
                  gateMin,
                );
                budgetBaseline = afterState;
              } catch {
                /* best-effort budget tracking; a read failure here must not fail the collect */
              }
            }
          }
          lastFile = storedName;
          emitImportDebug(caseId, debug, "succeeded"); // no dispatchImport here to write the line
        } catch (e) {
          // Nothing kept: the pass fails as it always has. Otherwise stop here and settle what
          // imported — the earlier artifacts are in the case and must cross the seam (#2817).
          if (!importedNames.length) throw e;
          midFailure = { index, err: e };
          break;
        }
      }
      importedAny = importedNames.length > 0;
      let notImported: string[] = [];
      if (midFailure) {
        const failedMsg = (midFailure.err as Error).message;
        recordImportFailure?.(caseId, "velociraptor-hunt", `hunt ${huntId}`, midFailure.err, inFlight);
        notImported = importable.slice(midFailure.index).map((a) => a.name);
        skipped.push(...notImportedRecords(notImported[0], failedMsg, notImported.slice(1)));
        done = completeness(skipped, cutShort, unread); // on the job BEFORE the seam grades (#2670)
        job = { ...job, ...done };
        if (await current()) await huntStore.upsert(caseId, job);
      }
      inFlight = undefined; // every artifact's line is written; a later failure is not an artifact's
      if (!midFailure)
        reportArtifactProgress(
          artifactFiles.length,
          `${artifactFiles.length}/${artifactFiles.length} artifact(s) imported`,
        );

      // 4) The uploaded JSON reports planned and stored above → dispatch. The skips (unknown kind,
      // super-only bundle, CSV/log with AI off) were made by planUploads, before the section. None after a
      // failed artifact: the collect has stopped (a guard refusal means the server is short of memory).
      const uploadsToImport = midFailure ? [] : evidence.uploads;
      for (const { up, kind: upKind, debug: upDebug, storedName, importedAt, seq } of uploadsToImport) {
        if (await ev.aiGateClosed(upKind, getControl, caseId)) continue; // AI turned off while it waited
        try {
          lastFile = storedName;
          options.onAiStatus?.(caseId, {
            status: "analyzing",
            phase: "extracting",
            at: importedAt,
            detail: `importing uploaded ${upKind} report ${up.name}`,
          });
          await dispatchImport(upKind, caseId, up.content, {
            label: storedName,
            idPrefix: `${seq}`,
            importedAt,
            minSeverity,
            superEvictions: capDropped, // an uploaded report that is itself a large export (#2831)
            debug: upDebug,
            fromVelociraptor: true,
          });
          logSiemFallback(caseId, up.name, upKind, upDebug); // a guessed JSON kind outlives the status (#1824)
          importedAny = true;
        } catch (e) {
          logLine(`[velociraptor] upload import failed (${up.name}): ${(e as Error).message}`);
          recordImportFailure?.(caseId, `velociraptor-upload:${upKind}`, up.name, e, upDebug); // the [import] FAILED line (#1438)
        }
      }
      if (!midFailure) options.onAiStatus?.(caseId, { status: "idle", at: new Date().toISOString() });

      // 5) The one combined settle, import record and undo checkpoint — for what imported, also when
      // a later artifact failed (veloHuntSettle.ts). Never throws: a failure is logged there.
      const settled = await settleHuntCollect(
        { options, autoTagImported, tagHeld, demoteForensicForCase, runStateExclusive, pushImportCheckpoint },
        {
          ...{ caseId, huntId: jobHuntId, stateBefore, importedAny, lastFile },
          ...{ bundleName: job.bundleName, artifactCount: job.artifacts.length },
          ...{ superTimelineAddedCount, capDropped, importBatchId: job.importingBatchId },
        },
      );
      const recovered = await rec.recoverFailedHuntSettle(deps, caseId, job, settled); // #2852, #2888
      const { addedEvents, addedIocs } = settled;
      const failure = midFailure
        ? midFailureMessage((midFailure.err as Error).message, importedNames, notImported, settled)
        : undefined;

      // #157: fill this hunt's outcome (by huntId), bundle or suggested, even when nothing was imported:
      // a hunt that ran empty is a recorded miss, never re-proposed as productive. Best-effort.
      if (options.huntOutcomeStore && !failure) {
        try {
          const cur = await options.huntOutcomeStore.load(caseId);
          // #80: run-to-run diff — only meaningful for a fingerprinted (non-bundle) hunt, and only
          // computed when this collect belongs to a DIFFERENT huntId than the fingerprint's last
          // recorded run (a genuine re-deploy, not just pulling stragglers off the same running hunt).
          let runDiff: HuntRunDiff | undefined;
          const fp = cur.find((o) => o.huntId === huntId)?.vqlFingerprint || ""; // `huntId` (param) === job.huntId, and stays non-null inside this closure (job is a reassignable `let`)
          if (fp && options.huntRunSnapshotStore) {
            try {
              const records = await options.huntRunSnapshotStore.load(caseId);
              const prevRecord = findHuntRunRecord(records, fp);
              const snapshot = mergeHuntRunSnapshots(snapshotFragments);
              // A run-diff is only SURFACED for a genuinely new run — no prior snapshot, or a different
              // huntId (a real re-deploy). A same-huntId re-collect is just stragglers checking into the
              // SAME running hunt, so it produces no diff of its own.
              const isNewRun = !prevRecord || prevRecord.huntId !== job.huntId;
              if (isNewRun) runDiff = diffHuntRuns(prevRecord?.snapshot, snapshot);
              // But ALWAYS advance the stored baseline to this collect's full result set — including
              // same-huntId re-collects — so the NEXT run diffs against the COMPLETE previous run rather
              // than its first partial collect (which would otherwise falsely report later-arriving rows
              // as "new since last run").
              const next = upsertHuntRunRecord(records, {
                vqlFingerprint: fp,
                huntId: job.huntId,
                capturedAt: new Date().toISOString(),
                snapshot,
              });
              await options.huntRunSnapshotStore.save(caseId, next);
            } catch (e) {
              logLine(`[hunt-run-diff] snapshot failed for hunt ${job.huntId}: ${(e as Error).message}`);
            }
          }
          // resultRows = the rows the hunt RETURNED (what the analyst sees); addedEvents = new-to-case
          // after dedup. Showing both stops "+1 event" reading as wrong next to a 10-row result table.
          const hid = job.huntId;
          const filled = {
            resultRows: totalRows,
            addedEvents,
            addedIocs,
            collectedAt: new Date().toISOString(),
            runDiff,
          };
          await options.huntOutcomeStore.update(caseId, (now) => fillOutcome(now, hid, filled)); // #3222 serialized
          options.onVeloHuntCollected?.(caseId, { huntId: job.huntId, rows: totalRows, added: addedEvents });
        } catch (e) {
          logLine(`[hunt-outcomes] fill failed for hunt ${job.huntId}: ${(e as Error).message}`);
        }
      }

      job = {
        ...job,
        status: failure ? "error" : "imported", // failed partway: what imported is settled (#2817)
        collectPhase: undefined,
        collectRows: undefined,
        importedAt: new Date().toISOString(),
        importFile: lastFile,
        addedEvents,
        addedIocs,
        error: failure,
        settleWarning: failure ? undefined : settleWarning(settled, recovered), // #2889
        ...done,
        emptyArtifacts: emptyArtifacts.length ? emptyArtifacts : undefined,
        superCappedArtifacts: superCapped.length ? superCapped : undefined,
      };
      notifyHuntCollect(options, caseId, job, settled); // #2978: before the write, so its failure cannot lose it
      if (await current()) await huntStore.upsert(caseId, job); // a forgotten hunt is not written back
      await regradeAfterCollect(options.stateStore, caseId, runStateExclusive, logLine); // final coverage (#2670)
      options.onVeloHunt?.(caseId);
      if (failure)
        options.onAiStatus?.(caseId, {
          status: "error",
          at: new Date().toISOString(),
          detail: `Velociraptor hunt collect failed: ${failure}`,
        });
      if (importedAny && !(failure && settled.error)) resynthesizeInBackground(caseId);
      else if (inventorySignature([before]) !== inventorySignature([job]))
        await deps.markConclusionsOutOfDate?.(caseId, "hunt outcome changed"); // what settles moved (#1612)
    } catch (err) {
      const record = (e: unknown) =>
        recordImportFailure?.(caseId, "velociraptor-hunt", `hunt ${huntId}`, e, inFlight);
      const io = { ...options, ...deps, huntStore, record };
      await collectFailed(io, caseId, huntId, err, ownOutcome(job, before)); // keeps its own result (#2850)
    } finally {
      // Never leave either held: both are per-case singletons, so a stranded one would block every
      // later import — the analyst's included — until the server restarts. Released in the reverse
      // of the acquire order.
      releaseImportLock?.();
      releaseImportLock = null;
      await releaseImportSlot(importSlot);
      // Best-effort: the scratch dir is process-scoped temp storage, not evidence — its rows are already
      // durably persisted (or the pass failed before anything used them), so a cleanup failure here must
      // never mask the actual outcome of the collect.
      if (scratchDir) await rm(scratchDir, { recursive: true, force: true }).catch(() => {});
    }
  }

  // Start a collect for one hunt, in the background, and say synchronously what it decided:
  //   "started" — this call owns a fresh collect pass.
  //   "queued"  — a collect was already in flight; ONE more pass will run when it finishes.
  // Either way the request is honored, which is what the 202 on the collect route promises. See the
  // file header for why dropping the second request instead was a real, silent bug (#195).
  async function listVeloHuntJobViews(caseId: string): Promise<VeloHuntJobView[]> {
    const jobs = (await options.veloHuntStore?.list(caseId)) ?? [];
    return jobs.map((j) => ({ ...j, collectActive: collectingNow.has(caseId, j.huntId) }));
  }

  function startVeloHuntCollect(caseId: string, huntId: string): "started" | "queued" {
    const inFlight = collectingNow.get(caseId, huntId);
    if (inFlight) {
      inFlight.rerun = true;
      return "queued";
    }

    const entry = { rerun: false };
    collectingNow.set(caseId, entry, huntId);
    void (async () => {
      try {
        // Re-check `rerun` AFTER each pass: requests that landed during the pass are served by one
        // more pass (they'd all read the same complete result set, so they collapse into one).
        // A pass that throws (only the hunt-store read outside its own try can) is logged and does
        // NOT cancel a queued rerun — the point of the queue is that a request always gets a pass.
        do {
          entry.rerun = false;
          try {
            await admittedCollect(caseId, huntId, () => collectVeloHuntOnce(caseId, huntId)); // #1920
          } catch (err) {
            logLine(`[velociraptor] collect pass failed for hunt ${huntId}: ${(err as Error).message}`);
          }
        } while (entry.rerun);
      } finally {
        collectingNow.delete(caseId, huntId);
      }
    })();
    return "started";
  }

  // Record a deployed hunt in the per-case hunting feedback loop ledger (#157). Best-effort + never
  // throws — an outcome-recording failure must not break a deploy. Stamps the time here. Re-deploying
  // the same huntId upserts. #3309: it first keeps the reported-run keys a deploy could evict.
  async function recordHuntDeploy(caseId: string, input: HuntDeployInput): Promise<void> {
    if (!options.huntOutcomeStore) return;
    try {
      const max = Number(process.env.DFIR_HUNT_OUTCOME_MAX) || HUNT_OUTCOME_MAX_DEFAULT;
      await options.huntOutcomeStore.update(
        caseId,
        recordDeployKeepingReports(store, caseId, logLine, input, max),
      );
    } catch (e) {
      logLine(`[hunt-outcomes] record deploy failed: ${(e as Error).message}`);
    }
  }

  return {
    veloHuntTimers,
    cancelVeloHuntTimersForCase: (caseId) => {
      veloHuntTimers.forget(caseId);
      stopVeloHuntStatusPollsForCase(caseId);
    },
    stopVeloHuntTimers: (caseId, huntId) => {
      const pending = veloHuntTimers.get(caseId, huntId);
      if (pending) clearTimeout(pending); // delete() only drops the entry
      veloHuntTimers.delete(caseId, huntId);
      stopVeloHuntStatusPoll(caseId, huntId);
    },
    startVeloHuntCollect,
    listVeloHuntJobViews,
    ...statusTimers, // schedule/poll/stop/resume, + resumeVeloHuntStatusPollsForCase (#3777)
    recordHuntDeploy,
    veloTempArtifactSweep: startVeloTempArtifactSweep(options), // created + started here, beside the hunt timers
  };
}
