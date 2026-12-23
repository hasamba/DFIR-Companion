/**
 * A drop-folder TEXT batch (#3676): a run of small uncompressed files of one kind (Defender advanced
 * hunting, generic SIEM, GCP / Azure activity — composition/dropBatchPlan.ts) merged into the case
 * with ONE whole-case load and ONE save per hold, instead of one each.
 *
 * PER FILE, AS ONE AT A TIME (composition/dropFolder.ts processDropFile → importIngest.ts
 * ingestStreamed): the file is read whole with O_NOFOLLOW and decoded the same way, its kind is
 * resolved again on the whole text (it must still be the batch's kind, or it is handed back to the
 * one-at-a-time path untouched), it is stored through the same evidence persist (its own sequence
 * number, stored copy, custody record and audit line), and the same importer parses and merges it,
 * in order, before the next file starts.
 *
 * WHAT IS SHARED. The files run inside merge holds (analysis/pipelineMergeSession.ts): the first
 * merge that needs the whole case loads it once, every later merge of the hold applies to the state
 * held in memory, and the hold saves, indexes and announces once. The tail is #2540's
 * (composition/importIngestBatchTail.ts): one settle — dual-write → tagger → demote — strictly after
 * the last hold saved, one import-meta record, one Undo step, one run record.
 *
 * THE HOLD. A hold keeps the case's state lock, so analyst edits wait for it. It ends after
 * DROP_BATCH_HOLD_MS of merging (a soft budget, checked between files) and the next file starts a
 * new hold — so a long run never blocks an edit for more than about one hold and its save.
 *
 * OUTCOMES. A file whose read, parse or merge fails fails alone (a merge is pure: the held state is
 * as it was). A held file's result stands only once its hold saved: a save that did not land fails
 * every file it held, and the cloud record ledger and coverage writes those files queued are dropped
 * with it (analysis/mergeSession.ts). A crash before a hold's save leaves the files in drop/ (they
 * move only after the batch returns) and the next sweep imports them again; a crash after it is
 * settled by the batch's crash marker (composition/dropBatchMarker.ts), as for the stream batch.
 */
import { releaseInterruptedSignIns } from "../analysis/ingest/signInAttempt.js";
import { basename } from "node:path";
import { withIngestAdmission, statusFromStore } from "../analysis/caseIngestAdmission.js";
import { createImportDebugRecorder, type ImportDebugRecorder } from "../analysis/importDebug.js";
import type { ImportCounts } from "../analysis/importNotification.js";
import {
  captureImportBaseline,
  releaseImportBaseline,
  type ImportBaseline,
} from "../analysis/importBaseline.js";
import { announceCaseMerge } from "../analysis/caseMerge.js";
import { withRulesReadFor } from "../analysis/importRulesRead.js";
import { MergeFlushError, type MergeSession } from "../analysis/mergeSession.js";
import { runMergeHold, type MergeHoldDeps } from "../analysis/pipelineMergeSession.js";
import { SUPER_ROWS_PER_IMPORT_MAX } from "../analysis/cloudStreamLimits.js";
import { DEFAULT_SUPER_MAX } from "../analysis/superTimelineStore.js";
import { getServerLogger } from "../logging/serverLogger.js";
import { decodeImportedText } from "../ingest/decodeText.js";
import type { ImportBase } from "../routes/context.js";
import { siemFallbackWarning } from "../routes/importNotes.js";
import { logSiemFallback } from "../routes/importDebugEmit.js";
import { recordImportRows } from "../storage/importRowsLog.js";
import { readDropFileBounded } from "./dropWholeRead.js";
import { DROP_BATCH_FILE_MAX_BYTES } from "./dropBatchPlan.js";
import type { DropBatchMarker } from "./dropBatchMarker.js";
import { persistTextEvidence, type PersistedText } from "./importEvidence.js";
import { sha256OfText } from "./dropRetryCopy.js";
import { dropImportHost, importHostFields } from "./kapeImportHost.js";
import {
  errorText,
  restOf,
  runTail,
  type BatchCollect,
  type BatchTailDeps,
} from "./importIngestBatchTail.js";
import type {
  BatchFile,
  BatchFileResult,
  DiskBatchDeps,
  DiskBatchResult,
  DropBatchRequest,
  IngestDiskBatch,
} from "./importIngestBatch.js";

/** A merge hold's soft time budget: the next file after it starts a new hold (#3676). */
export const DROP_BATCH_HOLD_MS = 20_000;

/** The case-timeline source each text kind's batch names (its Undo step and run record). */
const TEXT_BATCH_SOURCE: Readonly<Record<string, string>> = {
  mdehunting: "Defender advanced hunting",
  siem: "SIEM",
  cloud: "Cloud activity",
};

export interface TextBatchDeps extends Omit<DiskBatchDeps, "text" | "marker"> {
  marker: DropBatchMarker;
  /** The kind → importer dispatch every text import goes through (composition/importIngest.ts). */
  dispatchImport: (kind: string, caseId: string, text: string, base: ImportBase) => Promise<unknown>;
  /** Test seam: the hold budget. */
  holdMs?: number;
}

/** One file of a hold: its result so far, and whether its merge is held until the hold's save. */
interface HeldStep {
  file: BatchFile;
  result: BatchFileResult;
  storedName?: string;
  held: boolean;
  /** Its hold's save failed: nothing of it is in the case. */
  discarded?: boolean;
}

type FileStep = { stop: "mismatch" | "fallback" } | { stop?: undefined; step: HeldStep; rows: number };

/** The run's position, shared across its holds. */
class RunState {
  i = 0;
  reserve = 0;
  /** A file whose rows may be in the case waiting for the settle: the crash marker must stay. */
  marked = false;
  stop: DiskBatchResult["stop"];
  loads = 0;
  holds = 0;

  /** One file done: it owes the super-timeline up to `rows`. */
  took(rows: number): void {
    this.reserve += rows;
    this.i++;
  }

  stopAt(reason: NonNullable<DiskBatchResult["stop"]>): void {
    this.stop = reason;
  }

  /** The batch failed after it started (#3715): it ends here. */
  failure: string | undefined;
  failed(reason: string): void {
    this.stop = "failed";
    this.failure = reason;
  }

  /** A hold ended: its whole-case loads, and whether a file of it may wait for the settle. */
  holdEnded(loads: number, unsettled: boolean): void {
    this.holds++;
    this.loads += loads;
    this.marked ||= unsettled;
  }
}

export function createTextBatchIngest(deps: TextBatchDeps): IngestDiskBatch {
  const { store, options, importLock, marker } = deps;
  const holdMs = deps.holdMs ?? DROP_BATCH_HOLD_MS;
  const tailDeps: BatchTailDeps = {
    runCtx: {
      options,
      store,
      runStateExclusive: deps.runStateExclusive,
      importerRegistry: deps.importerRegistry,
    },
    settleDeps: deps.settleDeps,
    pushImportCheckpoint: deps.pushImportCheckpoint,
  };

  async function admitted(caseId: string, batch: DropBatchRequest, onFileDone: (r: string) => void) {
    const stateStore = options.stateStore;
    if (!options.pipeline || !stateStore) return fallback(batch, "no pipeline or state store");
    const pending = await marker.read(caseId).catch(() => ["unreadable"]);
    if (pending) return fallback(batch, "an earlier batch is not settled yet");
    let outcome: DiskBatchResult | null = null;
    let baselineTaken = false;
    try {
      await importLock.runSized(caseId, { incomingBytes: batch.bytes }, async () => {
        const baseline = await captureImportBaseline(stateStore, caseId, {
          markGrade: options.superTimelineStore ? true : undefined,
        }); // #2909
        baselineTaken = true;
        try {
          outcome = await section(caseId, batch, baseline, onFileDone);
        } finally {
          await releaseImportBaseline(stateStore, baseline);
        }
      });
    } catch (err) {
      // The section returned and only its cleanup (the import lock's release) failed: its outcome
      // stands — dropping it would leave finished files in drop/ to be imported again (#3715).
      if (outcome)
        getServerLogger().warn(`[drop] ${caseId}: batch cleanup failed — ${errorText(err)}`, { caseId });
      else if (baselineTaken)
        throw new TextBatchStartedError(err); // never import a started file twice
      else return fallback(batch, err instanceof Error ? err.message : String(err));
    }
    const done = outcome as DiskBatchResult | null;
    if (done?.results.some((r) => r.ok))
      await deps.afterImport(caseId, { kind: batch.kind }).catch((e: unknown) =>
        getServerLogger().warn(`[drop] ${caseId}: post-import marks failed — ${(e as Error).message}`, {
          caseId,
        }),
      );
    return done ?? fallback(batch, "the import section did not run");
  }

  function fallback(batch: DropBatchRequest, reason: string): DiskBatchResult {
    getServerLogger().info(
      `[drop] text batch of ${batch.files.length} not started (${reason}) — importing one by one`,
    );
    return { results: [], rest: batch.files, stop: "fallback" };
  }

  async function section(
    caseId: string,
    batch: DropBatchRequest,
    baseline: ImportBaseline,
    onFileDone: (relpath: string) => void,
  ): Promise<DiskBatchResult> {
    const startedAt = new Date().toISOString();
    const collect: BatchCollect = { imported: [], empties: [], folds: [], superPending: [] };
    const results: BatchFileResult[] = [];
    const run = new RunState();
    try {
      options.onImport?.(caseId);
      while (run.i < batch.files.length && !run.stop) {
        const { steps, failure } = await oneHold(caseId, batch, run);
        // Every outcome of the hold first: a progress tick that throws cannot hide a saved file.
        for (const { file, result, storedName } of steps) {
          results.push(result);
          if (result.ok && storedName)
            collect.imported.push({ relpath: file.relpath, storedName, disclosure: null });
        }
        for (const { file } of steps) onFileDone(file.relpath);
        if (failure !== undefined) run.failed(failure);
      }
      options.onAiStatus?.(caseId, { status: "idle", at: new Date().toISOString() });
    } catch (err) {
      run.failed(errorText(err)); // #3715: what finished is recorded, what never started is handed back
    }
    // #4063: every hold has saved or failed by now; a file whose merge was lost keeps no sign-ins.
    const { authObservationStore } = options;
    await releaseInterruptedSignIns(
      { opts: { authObservationStore, stateStore: options.stateStore! } },
      caseId,
    ).catch((e: unknown) =>
      getServerLogger().warn(`[drop] ${caseId}: sign-in check failed — ${errorText(e)}`, { caseId }),
    );
    let settleFailed = false;
    let counts: ImportCounts | undefined;
    if (collect.imported.length) {
      const source = TEXT_BATCH_SOURCE[batch.kind] ?? batch.kind;
      const tail = await runTail(tailDeps, {
        caseId,
        kind: batch.kind,
        source,
        label: `${source} drop batch (${collect.imported.length} files)`, // the Undo entry names the count
        assetHost: batch.assetHost,
        startedAt,
        baseline,
        collect,
      });
      if (tail.warnings.length) addWarnings(results, tail.warnings.join(" "));
      settleFailed = tail.settleFailed;
      counts = tail.counts;
    }
    if (run.marked && (settleFailed || !collect.imported.length)) {
      getServerLogger().warn(`[drop] ${caseId}: batch not settled — the next sweep settles its rows`, {
        caseId,
      });
    } else await marker.clear(caseId).catch(() => undefined);
    logBatch(caseId, batch, results, startedAt, run);
    return {
      results,
      rest: restOf(batch, results),
      ...(run.stop ? { stop: run.stop } : {}),
      ...(run.failure !== undefined ? { failure: run.failure } : {}),
      ...(counts ? { counts } : {}),
    };
  }

  /**
   * One hold: files merged until its budget is spent, then one save. Returns its files' outcomes,
   * and — never thrown — why the batch must end there (#3715).
   */
  async function oneHold(
    caseId: string,
    batch: DropBatchRequest,
    run: RunState,
  ): Promise<{ steps: HeldStep[]; failure?: string }> {
    const steps: HeldStep[] = [];
    let loads = 0;
    let bodyDone = false;
    let failure: string | undefined;
    try {
      const hold = await runMergeHold(holdDeps(), caseId, async (session) => {
        await holdFiles(caseId, batch, run, session, steps);
        bodyDone = true;
      });
      loads = hold.loads;
      getServerLogger().info(
        `[drop] ${caseId}: merge hold — ${steps.length} file(s), ${hold.held} merge(s) held, ${hold.loads} whole-case load(s), saved in ${(hold.flushMs / 1000).toFixed(1)} s`,
        { caseId },
      );
    } catch (err) {
      if (!(err instanceof MergeFlushError)) {
        failure = errorText(err);
        heldFailed(caseId, steps, failure, bodyDone);
        run.holdEnded(
          loads,
          steps.some((s) => !s.discarded),
        );
        return { steps, failure };
      }
      const reason = err.unknown
        ? `the batch's save of the case failed (${err.message.slice(0, 200)}) and could not be checked — rows of this file may be in the case; the next sweep grades them`
        : `the batch's save of the case failed (${err.message.slice(0, 200)}) — nothing of this file was kept`;
      getServerLogger().warn(`[drop] ${caseId}: ${reason}; ${err.labels.length} held file(s) failed`, {
        caseId,
      });
      for (const s of steps.filter((x) => x.held)) {
        s.result = { relpath: s.file.relpath, ok: false, reason, error: err.cause };
        s.discarded = !err.unknown; // an unknown outcome keeps the crash marker: its rows may be in
      }
    }
    // A file that reached its import and was not dropped with a failed save may have rows in the
    // case that wait for the settle: its crash-marker line must outlive an unsettled batch.
    run.holdEnded(
      loads,
      steps.some((s) => !s.discarded),
    );
    return { steps };
  }

  /**
   * A hold that failed past MergeFlushError (#3715). Its body threw: the session's merges were dropped,
   * so nothing of a held file is in the case — it fails (its evidence copy is already stored; a retry
   * would store another). Its body finished and the flush threw: whether the save landed is unknown —
   * the file fails and the crash marker stays, so the next sweep grades whatever landed. A file the
   * hold did not hold wrote on its own: its result stands.
   */
  function heldFailed(caseId: string, steps: HeldStep[], failure: string, bodyDone: boolean): void {
    const why = failure.slice(0, 200);
    const reason = bodyDone
      ? `the batch failed while saving the case (${why}) and the save could not be checked — rows of this file may be in the case; the next sweep grades them`
      : `the batch failed before this file's merge was saved (${why}) — nothing of this file was kept; drop it again to import it`;
    const held = steps.filter((x) => x.held);
    getServerLogger().warn(
      `[drop] ${caseId}: merge hold failed — ${why}; ${held.length} held file(s) failed`,
      {
        caseId,
      },
    );
    for (const s of held) {
      s.result = { relpath: s.file.relpath, ok: false, reason };
      s.discarded = !bodyDone;
    }
  }

  function holdDeps(): MergeHoldDeps {
    return {
      stateStore: options.stateStore!,
      withStateLock: deps.runStateExclusive,
      announce: (caseId, state) => announceCaseMerge(announceOpts(), caseId, { state, complete: true }),
    };
  }

  function announceOpts() {
    return {
      stateStore: options.stateStore!,
      ...(options.onState ? { onState: options.onState } : {}),
      ...(options.onStateChanged ? { onStateChanged: options.onStateChanged } : {}),
    };
  }

  async function holdFiles(
    caseId: string,
    batch: DropBatchRequest,
    run: RunState,
    session: MergeSession,
    steps: HeldStep[],
  ): Promise<void> {
    const started = Date.now();
    while (run.i < batch.files.length) {
      if (!(await roomFor(caseId, run.reserve))) {
        run.stopAt("capacity");
        return;
      }
      const file = batch.files[run.i];
      status(caseId, `drop batch: ${batch.kind} file ${run.i + 1}/${batch.files.length}`);
      const one = await importOne(caseId, batch, file, session);
      if (one.stop) {
        run.stopAt(one.stop);
        return;
      }
      run.took(one.rows);
      steps.push(one.step);
      if (Date.now() - started >= holdMs) return; // the hold's budget: save now, start a new hold
    }
  }

  /** Room for a whole per-import budget on top of what the batch still owes the super-timeline. */
  async function roomFor(caseId: string, reserve: number): Promise<boolean> {
    const superStore = options.superTimelineStore;
    if (!superStore) return true;
    const cap = Number(process.env.DFIR_SUPERTIMELINE_MAX) || DEFAULT_SUPER_MAX;
    const rows = await superStore.meta(caseId).then(
      (m) => m.rows,
      () => Infinity,
    );
    return rows + reserve + SUPER_ROWS_PER_IMPORT_MAX <= cap;
  }

  function status(caseId: string, detail: string): void {
    options.onAiStatus?.(caseId, {
      status: "analyzing",
      phase: "extracting",
      at: new Date().toISOString(),
      detail,
    });
  }

  /** One file: read, re-resolve, store, parse + merge. A mismatch hands the file back untouched. */
  async function importOne(
    caseId: string,
    batch: DropBatchRequest,
    file: BatchFile,
    session: MergeSession,
  ): Promise<FileStep> {
    const debug = createImportDebugRecorder();
    const name = basename(file.relpath);
    const text = await readText(file);
    if (text === null || !text.trim()) return { stop: "mismatch" }; // the solo path names what is wrong
    if (deps.importerRegistry().importers.has(batch.kind)) return { stop: "mismatch" };
    if (deps.resolveImportKind(name, text, debug) !== batch.kind) return { stop: "mismatch" };
    let markerWritten = false;
    let persisted: PersistedText;
    try {
      // The crash marker FIRST: a file whose settle is deferred must be recoverable, so a marker
      // that cannot be written ends the batch before this file touches anything.
      persisted = await persistTextEvidence(store, caseId, name, text, undefined, async (storedName) => {
        await marker.add(caseId, storedName);
        markerWritten = true;
      });
    } catch (err) {
      if (!markerWritten) {
        getServerLogger().warn(`[drop] ${caseId}: batch stopped — ${(err as Error).message}`, { caseId });
        return { stop: "fallback" };
      }
      return { step: failedStep(file, err, debug), rows: 0 };
    }
    // Recorded on the drop sweep's crash guard: a member retried after a restart reuses this copy (#3894).
    const { storedName, seq, importedAt } = persisted;
    await batch.onStored?.(file.relpath, { name: storedName, seq, importedAt, sha256: sha256OfText(text) });
    return importStored(caseId, batch, file, text, persisted, session, debug);
  }

  async function readText(file: BatchFile): Promise<string | null> {
    try {
      return decodeImportedText(await readDropFileBounded(file.fullPath, DROP_BATCH_FILE_MAX_BYTES));
    } catch {
      return null;
    }
  }

  /** Parse and merge one stored file, as ingestStreamed's dispatch does. */
  async function importStored(
    caseId: string,
    batch: DropBatchRequest,
    file: BatchFile,
    text: string,
    p: PersistedText,
    session: MergeSession,
    debug: ImportDebugRecorder,
  ): Promise<FileStep> {
    const before = session.state?.forensicTimeline.length;
    const base: ImportBase = {
      label: p.storedName,
      idPrefix: `${p.seq}`,
      importedAt: p.importedAt,
      onProgress: (done, total) => status(caseId, `${batch.kind} import — ${done}/${total}`),
      debug,
      ...importHostFields(dropImportHost(file.relpath)),
    };
    const held = () => session.heldLabels.includes(p.storedName);
    const kept = (): number => debug.summary().counts?.kept ?? 0;
    try {
      // The batch's run record names the rules each file's pre-grade read (#3747).
      await withRulesReadFor(caseId, p.storedName, () => deps.dispatchImport(batch.kind, caseId, text, base));
      await recordImportRows(store, caseId, p.seq, debug.summary().counts); // #2790
    } catch (err) {
      // Thrown after its merge was held: the rows are saved with the hold, so the file stands.
      if (!held())
        return { step: { ...failedStep(file, err, debug), storedName: p.storedName }, rows: kept() };
      const reason = (err as Error)?.message ?? String(err);
      const warning = `a step after the merge failed (${reason.slice(0, 200)})`;
      const step = {
        file,
        storedName: p.storedName,
        held: true,
        result: { relpath: file.relpath, ok: true, warning },
      };
      return { step, rows: kept() };
    }
    logSiemFallback(caseId, file.relpath, batch.kind, debug); // a guessed SIEM import is named (#1824)
    const grew = before !== undefined && session.state ? session.state.forensicTimeline.length - before : 0;
    const result: BatchFileResult = {
      relpath: file.relpath,
      ok: true,
      ...siemFallbackWarning(batch.kind, debug),
    };
    return { step: { file, storedName: p.storedName, held: held(), result }, rows: Math.max(kept(), grew) };
  }

  const statusOf = statusFromStore(store);
  return (caseId, batch, onFileDone) =>
    withIngestAdmission(store.casesRoot, caseId, () => admitted(caseId, batch, onFileDone), statusOf).catch(
      (err: unknown) => {
        if (err instanceof TextBatchStartedError) throw err.original;
        return fallback(batch, err instanceof Error ? err.message : String(err));
      },
    );
}

function failedStep(file: BatchFile, err: unknown, debug: ImportDebugRecorder): HeldStep {
  return {
    file,
    held: false,
    result: {
      relpath: file.relpath,
      ok: false,
      reason: (err as Error)?.message ?? String(err),
      error: err,
      debug,
    },
  };
}

/** A failure after a file of the batch started: it must propagate, never fall back. */
class TextBatchStartedError extends Error {
  constructor(readonly original: unknown) {
    super(original instanceof Error ? original.message : String(original));
  }
}

function addWarnings(results: BatchFileResult[], text: string): void {
  for (const r of results) if (r.ok) r.warning = r.warning ? `${r.warning} ${text}` : text;
}

function logBatch(
  caseId: string,
  batch: DropBatchRequest,
  results: BatchFileResult[],
  startedAt: string,
  run: RunState,
): void {
  const ok = results.filter((r) => r.ok).length;
  const ms = Date.now() - Date.parse(startedAt);
  getServerLogger().info(
    `[drop] ${caseId}: text batch of ${batch.files.length} ${batch.kind} file(s) — ${ok} imported, ${results.length - ok} failed, ${batch.files.length - results.length} handed back, ${run.holds} hold(s), ${run.loads} whole-case load(s), in ${(ms / 1000).toFixed(2)} s`,
    { caseId },
  );
}
