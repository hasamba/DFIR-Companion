/**
 * The drop-folder sweep's work loop (#2540): the ready files in one order (sorted by relpath), as
 * batches of small same-importer files (composition/dropBatchPlan.ts → importIngestBatch.ts) and
 * single files (composition/dropFolder.ts `processDropFile`, up to DROP_CONCURRENCY at once), and
 * every file's outcome recorded the same way whichever path imported it: one move to `_processed/`
 * or `_failed/`, one drop-log entry, one Jobs-row progress tick.
 *
 * Lifted out of dropFolder.ts, which sits at the 800-line limit.
 */
import { extname, join } from "node:path";
import type { FileHandle } from "node:fs/promises";
import type { DropFailure, PendingRawInput } from "../analysis/dropStatus.js";
import type { DropFileStat, DropMoveTo } from "../analysis/dropScan.js";
import { IMAGE_EXTS, stuckMoveNote } from "../analysis/dropScan.js";
import { addCounts, type ImportCounts } from "../analysis/importNotification.js";
import { assetHostFromDropRelpath } from "../analysis/assetHost.js";
import { isGzipMagic } from "../analysis/cloudStreamReader.js";
import type { ImportDebugRecorder } from "../analysis/importDebug.js";
import { logLine } from "../logging/serverLogger.js";
import { openNoFollow } from "../storage/noFollowRead.js";
import { sniffImportFileHeadDetail } from "../routes/importFileHead.js";
import { joinReasons, type ProcessedVersion } from "./dropStuck.js";
import { sniffDropTextFile, type DropTextSniffDeps } from "./dropTextSniff.js";
import {
  DROP_BATCH_FILE_MAX_BYTES,
  DROP_BATCH_KINDS,
  planDropWork,
  sortByRelpath,
  type DropSniff,
  type DropWorkItem,
} from "./dropBatchPlan.js";
import type {
  BatchFileResult,
  DiskBatchIngest,
  DiskBatchResult,
  DropBatchRequest,
} from "./importIngestBatch.js";
import { errorText } from "./importIngestBatchTail.js";
import type { DropInFlight } from "./dropInFlight.js";
import type { DropResumed, DropRetry, DropStoredCopy } from "./dropRetryCopy.js";
import { runImportAttempt } from "../analysis/importAttempt.js";

/** Single files imported at once (imports still serialize on the case's import lock). */
export const DROP_CONCURRENCY = 4;

/** What one file's import told the sweep (composition/dropFolder.ts `processDropFile`). */
export interface DropOutcome {
  ok: boolean;
  reason?: string;
  pending?: PendingRawInput;
  submitted?: string;
  warning?: string;
  /** Not finished and safe to retry: the file stays in drop/ and the next sweep runs it again (#2714). */
  deferred?: string;
  /** The import's settled counts (#2982); absent when the path could not see its settle. */
  counts?: ImportCounts;
  /** Set aside, not imported and not a failure (#3731): moved to `_skipped/`, logged SKIPPED with this reason. */
  skipped?: string;
  /** The import wrote its own "import" activity entry (an offline collection, #3357): the sweep adds none (#3368). */
  selfLogged?: true;
  /** A retry after a restart that reused the interrupted attempt's stored copy (#3884). */
  resumed?: DropResumed;
}

export interface SweepTally {
  imported: string[];
  submitted: { relpath: string; reason: string }[];
  failed: DropFailure[];
  warned: DropFailure[];
  pendingRawInputs: PendingRawInput[];
  /** Set aside in `_skipped/` with the reason (#3731); absent in older tallies. */
  skipped?: DropFailure[];
  /** Each finished evidence import's settled counts, null when it returned none (#2982); a batch adds one. */
  counts?: (ImportCounts | null)[];
}

/** A dropped screenshot: a capture, not an evidence import — it has no event counts. */
export const isDropImage = (relpath: string): boolean => IMAGE_EXTS.has(extname(relpath).toLowerCase());

/** One finished import's counts into the tally; an unknown one is kept as unknown, never read as zero (#2982). */
export function tallyCounts(tally: Pick<SweepTally, "counts">, counts: ImportCounts | undefined): void {
  tally.counts?.push(counts ?? null);
}

/** The sweep's total: the sum when every finished import returned counts, else unknown (#2982). */
export function sweepCounts(entries: readonly (ImportCounts | null)[] = []): ImportCounts | undefined {
  if (!entries.length || entries.includes(null)) return undefined;
  return entries.reduce<ImportCounts | undefined>((sum, c) => addCounts(sum, c ?? undefined), undefined);
}

/** A batch settles once, so its counts are tallied once — and only when one of its files imported. */
export function noteBatchCounts(
  tally: Pick<SweepTally, "counts">,
  r: Pick<DiskBatchResult, "results" | "counts">,
): void {
  if (r.results.some((res) => res.ok)) tallyCounts(tally, r.counts);
}

export interface DropSweepDeps {
  caseId: string;
  dropDir: string;
  /** `retry`: the crash guard's record of earlier attempts of this file (#3884); absent without a guard. */
  processFile: (file: DropFileStat, retry?: DropRetry) => Promise<DropOutcome>;
  moveDropFile: (
    dropDir: string,
    relpath: string,
    ok: DropMoveTo,
    processed?: ProcessedVersion,
  ) => Promise<void>;
  /** The file left the watched area: forget its settle memory and its PENDING mark. */
  forget: (relpath: string) => void;
  /** One Jobs-row tick: files done / total. */
  progress: (relpath: string) => void;
  resolveImportKind: (filename: string, text: string, debug?: ImportDebugRecorder) => string;
  recordImportFailure: (name: string, err: unknown, debug?: ImportDebugRecorder) => void;
  /** Absent in wirings without the batch path (tests): every file imports on its own. */
  dropBatch?: DiskBatchIngest;
  /** The drop folder's routing the text batch's sniff mirrors (#3676); absent → no text batch. */
  textSniff?: DropTextSniffDeps;
  /** Called after each file's outcome is tallied, so the log and status can be written as files finish (#2715). */
  onRecorded?: (tally: SweepTally) => Promise<void>;
  /** The crash-loop guard (#2713, composition/dropInFlight.ts); absent → no guard. */
  inFlight?: DropInFlight;
  /**
   * One finished evidence import — a file, or a batch once — for its "import" activity entry (#3368).
   * Called as each settles, so a later file that throws does not lose the earlier entries.
   */
  onSettledImport?: (label: string, counts: ImportCounts | undefined, resumed?: DropResumed) => void;
}

/** Import `ready` in relpath order, batching what may batch; every file's outcome is recorded. */
export async function runDropSweep(ready: readonly DropFileStat[], deps: DropSweepDeps): Promise<SweepTally> {
  // A Jobs-row tick is best effort: one that throws never ends a batch or the files after it (#3715).
  const d: DropSweepDeps = {
    ...deps,
    progress: (relpath) => {
      try {
        deps.progress(relpath);
      } catch (e) {
        logLine(`[drop] ${deps.caseId}: progress tick failed — ${errorText(e)}`);
      }
    },
  };
  const tally: SweepTally = {
    imported: [],
    submitted: [],
    failed: [],
    warned: [],
    pendingRawInputs: [],
    skipped: [],
    counts: [],
  };
  const ordered = sortByRelpath(ready);
  const sniffs = d.dropBatch ? await sniffAll(ordered, d) : new Map<string, DropSniff>();
  let work: DropWorkItem[] = planDropWork(ordered, sniffs);
  let batching = !!d.dropBatch;
  while (work.length) {
    const head = work[0];
    if (head.type === "solo" || !batching || !d.dropBatch) {
      const segment: DropFileStat[] = [];
      while (work.length && (work[0].type === "solo" || !batching)) {
        const item = work.shift()!;
        segment.push(...(item.type === "solo" ? [item.file] : item.files));
      }
      await runSolos(segment, d, tally);
      continue;
    }
    work.shift();
    if (head.type !== "batch") continue;
    const stats = new Map(head.files.map((f) => [f.relpath, f]));
    const ingest = head.mode === "text" ? d.dropBatch.ingestTextBatch : d.dropBatch.ingestDiskBatch;
    if (!ingest) {
      work.unshift(...head.files.map((file): DropWorkItem => ({ type: "solo", file })));
      continue;
    }
    if (await batchHasUnreturnedStart(d, head.files)) {
      work.unshift(...head.files.map((file): DropWorkItem => ({ type: "solo", file })));
      continue;
    }
    const guard = d.inFlight;
    let started = false;
    let recorded = false;
    const request: DropBatchRequest = {
      kind: head.kind,
      assetHost: head.assetHost,
      files: head.files.map((f) => ({ relpath: f.relpath, fullPath: join(d.dropDir, f.relpath) })),
      bytes: head.files.reduce((n, f) => n + f.size, 0),
      // Each member's stored copy, so a member retried after a restart reuses it (#3894).
      ...(guard?.recordStored
        ? {
            onStored: async (relpath: string, copy: DropStoredCopy) => {
              recorded = true;
              await guard.recordStored!(d.caseId, relpath, stats.get(relpath)!, copy);
            },
          }
        : {}),
    };
    let r: DiskBatchResult;
    try {
      // A batch's members (text and gzip, #3895) count their starts once the batch holds the case's
      // import section (#3685), like a single file: a batch queued behind an import that kills the
      // server is not blamed.
      r = guard
        ? await runImportAttempt(
            async () => {
              started = true;
              for (const f of head.files) await guard.begin(d.caseId, f.relpath, f);
            },
            () => ingest(d.caseId, request, d.progress),
          )
        : await ingest(d.caseId, request, d.progress);
    } catch (e) {
      // Thrown before any of its files started (a batch that fails after one started returns
      // `stop: "failed"` instead, #3715): its files stay in drop/ for the next sweep, and every file
      // recorded so far still gets its line.
      logLine(
        `[drop] ${d.caseId}: batch failed — ${(e as Error).message}; the rest waits for the next sweep`,
      );
      if (guard && (started || recorded)) for (const f of head.files) await guard.end(d.caseId, f.relpath);
      break;
    }
    await recordBatch(head.files, r, stats, d, tally, guard && (started || recorded) ? guard : undefined);
    noteBatchCounts(tally, r);
    const done = r.results.filter((res) => res.ok).length;
    if (done) d.onSettledImport?.(`drop batch (${done} file${done === 1 ? "" : "s"})`, r.counts);
    const rest = r.rest.map((f) => stats.get(f.relpath)!);
    if (r.stop === "failed")
      // Failed after it started (#3715): its finished and failed files are recorded above; the rest
      // never started and imports one by one now, where a failure that repeats fails that file alone.
      logLine(
        `[drop] ${d.caseId}: batch failed after ${r.results.length} file(s) — ${r.failure ?? "unknown error"}; ${rest.length} left import one by one`,
      );
    if (!rest.length) continue;
    if (r.stop === "mismatch") {
      // The file that no longer fits imports on its own, in place; the rest is planned again.
      work = [{ type: "solo", file: rest[0] }, ...planDropWork(rest.slice(1), sniffs), ...work];
    } else {
      batching = false; // near the super-timeline cap, or the batch could not start: one by one
      work = [...rest.map((file): DropWorkItem => ({ type: "solo", file })), ...work];
    }
  }
  return tally;
}

/**
 * The crash-loop guard for a batch, text (#3676) or gzip (#3895) (composition/dropInFlight.ts): true
 * when a member has a start that never returned — the run then imports one by one, where the guard
 * refuses only the file that keeps stopping the server. The members' starts are counted once the
 * batch is granted the import section (#3685).
 */
async function batchHasUnreturnedStart(d: DropSweepDeps, files: readonly DropFileStat[]): Promise<boolean> {
  const guard = d.inFlight;
  if (!guard?.started) return false;
  for (const f of files) if (await guard.started(d.caseId, f.relpath, f)) return true;
  return false;
}

/**
 * The head sniff of every file that could batch — small gzip CloudTrail, or (#3676) a small text file
 * of a text-batch kind the one-at-a-time path would read whole. Advisory; the batch re-checks.
 */
async function sniffAll(files: readonly DropFileStat[], d: DropSweepDeps): Promise<Map<string, DropSniff>> {
  const out = new Map<string, DropSniff>();
  const textOn = !!d.textSniff && !!d.dropBatch?.ingestTextBatch;
  for (const f of files) {
    if (f.size > DROP_BATCH_FILE_MAX_BYTES) continue;
    const full = join(d.dropDir, f.relpath);
    const sniff = await sniffDropFile(full, f.relpath, d.resolveImportKind);
    if (sniff && DROP_BATCH_KINDS.has(sniff.kind)) out.set(f.relpath, sniff);
    else if (!sniff && textOn) {
      const text = await sniffDropTextFile(full, f, d.resolveImportKind, d.textSniff!);
      if (text) out.set(f.relpath, text);
    }
  }
  return out;
}

/** A gzip file's importer, from its decompressed head through a no-follow handle; else undefined. */
export async function sniffDropFile(
  fullPath: string,
  relpath: string,
  resolveImportKind: DropSweepDeps["resolveImportKind"],
): Promise<DropSniff | undefined> {
  let handle: FileHandle | undefined;
  try {
    handle = await openNoFollow(fullPath);
    const magic = Buffer.alloc(2);
    const { bytesRead } = await handle.read(magic, 0, 2, 0);
    if (!isGzipMagic(magic.subarray(0, bytesRead))) return undefined;
    const { sample, gzip } = await sniffImportFileHeadDetail(handle);
    const name = relpath.split(/[\\/]/).pop() ?? relpath;
    const kind = resolveImportKind(name.replace(/\.gz$/i, ""), sample);
    return { kind, gzip, assetHost: assetHostFromDropRelpath(relpath) || "" };
  } catch {
    return undefined; // the solo path reads it and names whatever is wrong
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

async function runSolos(files: readonly DropFileStat[], d: DropSweepDeps, tally: SweepTally): Promise<void> {
  for (let i = 0; i < files.length; i += DROP_CONCURRENCY) {
    // Settled, not all: a sweep-level failure waits for the group's other imports before it ends the
    // sweep, so none runs on after the sweep has released the case (#3687).
    const group = await Promise.allSettled(
      files.slice(i, i + DROP_CONCURRENCY).map(async (file) => {
        try {
          await runSolo(file, d, tally);
        } finally {
          d.progress(file.relpath);
        }
      }),
    );
    const failed = group.find((r): r is PromiseRejectedResult => r.status === "rejected");
    if (failed) throw failed.reason;
  }
}

/**
 * One file's import, its rejection made that file's failure (#3687): an error that escapes the
 * file's own handling fails the file — moved to `_failed/`, named in the drop log — instead of the
 * whole sweep, which left the file in drop/ to be started again, and stored again, on every sweep.
 */
async function processOrFail(file: DropFileStat, d: DropSweepDeps, retry?: DropRetry): Promise<DropOutcome> {
  try {
    return await (retry ? d.processFile(file, retry) : d.processFile(file));
  } catch (err) {
    const reason = (err as Error)?.message || String(err);
    logLine(`[drop] ${d.caseId}: ${file.relpath} failed — ${reason}`);
    d.recordImportFailure(file.relpath.split(/[\\/]/).pop() ?? file.relpath, err);
    return { ok: false, reason };
  }
}

/**
 * One single file: refused when its earlier imports kept killing the server (#2713), else imported
 * with its start counted once its import holds the case's import section.
 */
async function runSolo(file: DropFileStat, d: DropSweepDeps, tally: SweepTally): Promise<void> {
  const guard = d.inFlight;
  if (!guard) return void (await recordOutcome(file, await processOrFail(file, d), d, tally));
  const refused = await guard.refusal(d.caseId, file.relpath, file);
  if (refused) {
    // The entry stays until the file has left drop/: a failed move refuses it again next sweep.
    if (await recordOutcome(file, { ok: false, reason: refused }, d, tally))
      await guard.end(d.caseId, file.relpath);
    return;
  }
  // The copy an unreturned start of this version stored, read before `begin` (#3884).
  const prior = (await guard.storedCopy?.(d.caseId, file.relpath, file)) ?? undefined;
  let marked = false;
  const retry: DropRetry = {
    ...(prior ? { prior } : {}),
    record: async (copy) => {
      marked = true; // an entry now exists, even when no start is ever counted (AI off): `end` clears it
      await guard.recordStored?.(d.caseId, file.relpath, file, copy);
    },
  };
  // The entry is cleared only after the move (#3933): a stop between the import's return and the move
  // leaves the file in drop/ with its entry, so the retry reuses the stored copy. A failed move is
  // remembered as stuck and retried as a move, never re-imported, so the entry is cleared then too.
  try {
    const outcome = await runImportAttempt(
      async () => {
        marked = true;
        await guard.begin(d.caseId, file.relpath, file);
      },
      () => processOrFail(file, d, retry),
    );
    await recordOutcome(file, outcome, d, tally);
  } finally {
    if (marked) await guard.end(d.caseId, file.relpath);
  }
}

/**
 * A batch's results recorded, each member's in-flight entry cleared only after that member's move
 * (#3936), as a single file's is (#3933): a stop between the batch's return and a member's move leaves
 * that member in drop/ with its entry, so the retry reuses its stored copy. A failed move is retried
 * as a move, never re-imported, so it clears the entry too. The members that never started (`rest`,
 * imported one by one next) and any left when recording throws are cleared last.
 */
async function recordBatch(
  files: readonly DropFileStat[],
  r: DiskBatchResult,
  stats: ReadonlyMap<string, DropFileStat>,
  d: DropSweepDeps,
  tally: SweepTally,
  guard: DropInFlight | undefined,
): Promise<void> {
  const ended = new Set<string>();
  const end = async (relpath: string): Promise<void> => {
    if (!guard || ended.has(relpath)) return;
    ended.add(relpath);
    await guard.end(d.caseId, relpath);
  };
  try {
    for (const res of r.results) {
      await recordBatchResult(stats.get(res.relpath)!, res, d, tally);
      await end(res.relpath);
    }
  } finally {
    for (const f of files) await end(f.relpath);
  }
}

async function recordBatchResult(
  file: DropFileStat,
  res: BatchFileResult,
  d: DropSweepDeps,
  tally: SweepTally,
): Promise<void> {
  if (!res.ok && res.error !== undefined)
    d.recordImportFailure(file.relpath.split(/[\\/]/).pop() ?? file.relpath, res.error, res.debug);
  await recordOutcome(file, { ok: res.ok, reason: res.reason, warning: res.warning }, d, tally, true);
}

/**
 * One file's move and its tally entry — the same for a single file and a batch member. True: moved.
 * A batch member's counts are its batch's, tallied once by `noteBatchCounts`, so `batched` skips them.
 */
async function recordOutcome(
  file: DropFileStat,
  res: DropOutcome,
  d: DropSweepDeps,
  tally: SweepTally,
  batched = false,
): Promise<boolean> {
  if (res.pending) {
    // Raw input awaiting a tool: keep it in place (don't move, keep tracked) so the banner's
    // "Run <tool>" can act on it and a later config/auto-run picks it up next sweep.
    tally.pendingRawInputs.push(res.pending);
    await d.onRecorded?.(tally);
    return false;
  }
  if (res.deferred) {
    // Interrupted (a hunt zip whose progress could not be recorded): left in place, still tracked,
    // so the next stable poll resumes it rather than filing it as finished.
    logLine(`[drop] ${file.relpath} left in drop/ for the next sweep: ${res.deferred}`);
    return false;
  }
  // A failed move is named to the analyst, merged into the file's one warning or failure
  // entry (buildSweepLogEntries reads only the first warning per file) (#2281).
  const to = res.skipped ? "skipped" : res.ok;
  const moveNote = await d.moveDropFile(d.dropDir, file.relpath, to, file).then(
    () => undefined,
    (e) => {
      logLine(`[drop] move failed for ${file.relpath}: ${(e as Error).message}`);
      return stuckMoveNote(to, (e as Error).message);
    },
  );
  // A submitted file still counts as "imported" for the dashboard's drop banner (it was
  // accepted and moved), but the drop-log records it as SUBMITTED until the analysis lands.
  const warning = res.ok ? joinReasons(res.warning, moveNote) : "";
  if (warning) tally.warned.push({ relpath: file.relpath, reason: warning });
  if (res.ok && res.submitted) {
    tally.imported.push(file.relpath);
    tally.submitted.push({ relpath: file.relpath, reason: joinReasons(res.submitted, moveNote) });
  } else if (res.ok) {
    tally.imported.push(file.relpath);
    // A finished evidence import: submitted files and screenshots have no counts to give (#2982).
    if (!batched && !isDropImage(file.relpath)) {
      tallyCounts(tally, res.counts);
      if (!res.selfLogged && res.resumed) d.onSettledImport?.(file.relpath, res.counts, res.resumed);
      else if (!res.selfLogged) d.onSettledImport?.(file.relpath, res.counts);
    }
  } else if (res.skipped) {
    tally.skipped?.push({ relpath: file.relpath, reason: joinReasons(res.skipped, moveNote) }); // runDropSweep always sets it
  } else
    tally.failed.push({
      relpath: file.relpath,
      reason: joinReasons(res.reason ?? "import failed", moveNote),
    });
  d.forget(file.relpath); // moved out of the watched area
  await d.onRecorded?.(tally);
  return moveNote === undefined;
}
