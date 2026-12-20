/**
 * The evidence drop folder — a per-case `cases/<id>/drop/` inbox where anything copied in, at any
 * depth, is auto-imported through the SAME chain as the Import button. Lifted out of createApp
 * by #416; its timer lifecycle is pinned by tests/server/timerLifecycle.test.ts.
 *
 * POLLING, NOT fs.watch. `cases/` very often lives in a Dropbox/OneDrive-synced folder, where watch
 * events are unreliable or arrive before the file is whole (the same reason atomicWrite retries
 * sync locks). One global self-rescheduling poller sweeps every case — mirroring resumeVeloMonitors
 * — and a file must be seen UNCHANGED (size + mtime) by two consecutive sweeps before it is read,
 * so a half-copied 4 GB image is never parsed as truncated evidence.
 *
 * THE MOVE IS THE FILE DEDUP (records: the record ledger; a crash before it: #3778). On success a
 * file goes to drop/_processed/, on failure to drop/_failed/, and the scanner skips both subtrees.
 * A file awaiting a tool is the one exception: it stays put (so the dashboard's "Run <tool>" can
 * still act on it) and is tracked in memory instead.
 *
 * SYMLINKS AND HARDLINKS ARE REFUSED, when listing and again as part of every read. The second
 * check is not a re-check of the path — that left a TOCTOU window, since the path could be swapped
 * between checking it and reading it — but a descriptor opened with O_NOFOLLOW and verified by
 * fstat, which the read then draws from (storage/noFollowRead.ts). A synced cases/ root is exactly
 * where a symlink-to-/etc/shadow is realistic, and a hardlink is indistinguishable from a normal
 * file via stat — but a legitimately dropped file is always nlink === 1, so nlink > 1 means some
 * other directory entry aliases the same inode.
 *
 * ARMED ONLY WHEN options.dropStatusStore IS WIRED (i.e. by startServer), so createApp-only unit
 * tests never spin up a filesystem poller.
 */
import { basename, dirname, extname, join, relative } from "node:path";
import { readdir, stat, lstat, mkdir, rename, rm, writeFile, type FileHandle } from "node:fs/promises";
import { copyHandleBounded } from "../storage/handleCopy.js";
import { exportStagingRoot as stagingRoot } from "../storage/exportStaging.js"; // decrypted collections (#3336)
import type { CaseStore } from "../storage/caseStore.js";
import { openNoFollow, readHeadNoFollow, LinkGuardError } from "../storage/noFollowRead.js";
import { isSafeDropRelpath } from "../storage/dropRelpath.js";
import type { AppOptions } from "./appOptions.js";
import type { AiControl } from "../analysis/aiControl.js";
import type { CaptureMetadata } from "../types.js";
import { dropToolFor, suggestedToolForExtension, type ToolConfig } from "../integrations/tools/toolConfig.js";
import { createToolRunCache, type ToolRunCache } from "../integrations/tools/toolProvenance.js";
import { ingestCapture } from "../ingest/captureIngest.js";
import { detectBinaryImportKind } from "../analysis/macBinaryDetect.js";
import { MAX_INPUT_BYTES } from "../analysis/bplistReader.js";
import { FileTooLargeError } from "../storage/boundedRead.js";
import { maxImportFileBytes } from "../routes/importFileHead.js";
import type { IngestDiskFile } from "./importIngestDisk.js";
import type { DiskBatchIngest } from "./importIngestBatch.js";
import { runDropSweep, type DropOutcome } from "./dropBatch.js";
import { createDropStreamer, isGzipMagic, createGzipDropHandler, WINLOG_MIN } from "./dropStreamed.js";
import { prepareHuntDrops } from "./dropHuntFolder.js";
import { createHuntZipHandler, isZipCandidate } from "./dropHuntZip.js";
import { pruneHuntZipLedgers } from "./dropHuntZipLedger.js";
import { withOfflineCollections } from "./dropOfflineCollection.js";
import { offlineCollectionsPort } from "./offlineCollectionUpload.js";
import type { OfflineCollectionsPort } from "../routes/context.js";
import type { IngestArtifactFile, IngestArtifactMap } from "./offlineCollectionRows.js";
import { createSweepProgress, type HuntProgress } from "./dropSweepProgress.js";
import { huntHeldStoreFor } from "../analysis/huntHeldStore.js";
import { applyDropHolds, holdFolderPlan } from "./dropHeld.js";
import { clearStaging } from "./dropHuntExtract.js";
import { createDropInFlight } from "./dropInFlight.js";
import { ingestDropBinary, ingestDropText, type DropIngestBinary } from "./dropRetryCopy.js";
import type { DropIngestStreamed, DropRetry } from "./dropRetryCopy.js";
import {
  createDropWholeReader,
  DropReadDeferredError,
  dropTooLargeReason,
  readDropFileBounded,
} from "./dropWholeRead.js";
import {
  selectReadyFiles,
  excludeStuck,
  classifyDropFile,
  shouldIgnoreDropFile,
  isOversize,
  dropReadLimitsFromEnv,
  DROP_PROCESSED,
  DROP_FAILED,
  DROP_SKIPPED,
  dropMoveFolder,
  type DropMoveTo,
  DROP_README,
  DROP_README_TEXT,
  type DropFileStat,
  type StuckDropFile,
} from "../analysis/dropScan.js";
import { createSweepRecorder } from "./dropIncremental.js";
import { unknownDropOutcome } from "./dropUnknown.js";
import { createDropLinkReporter, type DropLink } from "./dropLinkReport.js";
import { dropImportHost } from "./kapeImportHost.js";
import type { NotificationEvent } from "../analysis/notifications.js";
import { dropActivityHook, notifyDropSweep, notifyDropSweepFailed } from "./dropImportNotify.js";
import { createDropClosedWaiting } from "./dropClosedWaiting.js";
import { createImportDebugRecorder, type ImportDebugRecorder } from "../analysis/importDebug.js";
import { logSiemFallback } from "../routes/importDebugEmit.js";
import { siemFallbackWarning } from "../routes/importNotes.js";
import type { RegisteredJob } from "../analysis/jobManager.js";
import type { DropToolRun, ModelCallHooks } from "./importIngest.js";
import { logLine } from "../logging/serverLogger.js";
import { admitIngest, CaseArchivingError } from "../analysis/caseIngestAdmission.js";
import { generationOf, runInCaseScope } from "../storage/caseIncarnation.js";
import { createDropStuckTracker, type DropFingerprint, type ProcessedVersion } from "./dropStuck.js";
import { CaseKeyedMap, CaseKeyedSet, type PerCaseMap, type PerCaseSet } from "../storage/caseKeyedState.js";
import { createDropParked } from "./dropParked.js";

/** A case's drop inbox. Exported so the SO-CRATES hand-off can close its drop-log line (#416). */
export function dropDirOf(store: CaseStore, caseId: string): string {
  return join(store.caseDir(caseId), "drop");
}

export interface DropFolderDeps {
  store: CaseStore;
  options: AppOptions;
  hasAiProvider: () => boolean;
  getControl: (caseId: string) => Promise<AiControl>;
  recordImportFailure: (
    caseId: string,
    kind: string,
    filename: string,
    err: unknown,
    debug?: ImportDebugRecorder,
  ) => void;
  dispatchNotify: (event: NotificationEvent) => void;
  resolveImportKind: (filename: string, text: string, debug?: ImportDebugRecorder) => string;
  ingestStreamed: DropIngestStreamed; // a retry after a restart reuses its stored copy (#3884)
  // A cloud export or Plaso file streamed from the sweep's own no-follow handle (#2336): a gzip, or
  // a file over DFIR_DROP_MAX_BYTES, imported as Import-from-path imports it instead of refused.
  ingestDiskFile: IngestDiskFile;
  // Small same-importer files as one merge-and-settle step (#2540); absent → every file on its own.
  dropBatch?: DiskBatchIngest;
  // The one binary import kind this codebase natively decodes (#1013's own macOS Background Task
  // Management parser) — consulted BEFORE the raw-tool-input routing below claims a matching file,
  // so a real BTM (name + bplist00 magic both required) auto-imports instead of sitting as a
  // "run external tool" pending banner forever.
  ingestMacLoginItemBinary: DropIngestBinary; // a retry after a restart reuses its stored copy (#3901)
  // External-tool routing for raw (non-text) inputs.
  liveToolConfigs: () => Map<string, ToolConfig>;
  resolveToolForExt: (ext: string, configured: Map<string, ToolConfig>) => string | null;
  rawExtClaimed: (ext: string) => boolean;
  runDropToolAndIngest: (
    caseId: string,
    toolId: string,
    fullPath: string,
    opts: { name: string; dropRelpath?: string; cache?: ToolRunCache; debug?: ImportDebugRecorder } & {
      retry?: DropRetry; // #3901: the tool's output reuses the interrupted attempt's copy
    },
  ) => Promise<DropToolRun>;
  // A dropped image joins the SAME capture + vision path as POST /captures.
  indexCaptureText: (metadata: CaptureMetadata) => void;
  captureBuffers: PerCaseMap<CaptureMetadata[]>;
  flush: (caseId: string) => Promise<void>;
  // #2785: the import memory guard, asked before a large under-cap file is read whole; and the size
  // from which that file counts its crash-loop start before the read (tests inject a small one).
  admitImport?: Parameters<typeof createDropWholeReader>[0]["admit"];
  dropEarlyMarkBytes?: number;
  dropWholeReadSafeBytes?: number; // #2813: a whole-read ceiling below the cap, injected by tests
  dropDiskLimits?: Parameters<typeof createGzipDropHandler>[1]; // gzip bound, free-space probe (#3673)
  ingestVeloArtifactMap?: IngestArtifactMap; // a Velociraptor offline collection zip's rows (#3336)
  ingestVeloArtifactFile?: IngestArtifactFile; // its results over the in-memory cap, streamed (#3356)
}

export interface DropFolder {
  /** False when DFIR_DROP_ENABLED is off; the dashboard reports this. */
  readonly watchEnabled: boolean;
  /** Per-case size+mtime memory of files awaiting settle. Exposed for the drop-status route. */
  readonly seen: PerCaseMap<Map<string, { size: number; mtimeMs: number }>>;
  /** Cases with a sweep in flight (a second sweep of the same case is skipped). */
  readonly scanning: PerCaseSet;
  /** Files already logged PENDING, so a waiting raw file gets one line, not one per poll. */
  readonly pendingLogged: PerCaseMap<Set<string>>;
  /** Handled files whose move out of drop/ failed, held back from re-import while unchanged (#2281). */
  readonly stuck: PerCaseMap<Map<string, StuckDropFile>>;
  ensureDropFolders(caseId: string): Promise<void>;
  moveDropFile(dropDir: string, relpath: string, ok: DropMoveTo, processed?: ProcessedVersion): Promise<void>;
  /** The version of a drop file about to be processed, to pass to moveDropFile (#2283). */
  fingerprintDropFile(dropDir: string, relpath: string): Promise<DropFingerprint | null>;
  scanCaseDrops(caseId: string): Promise<void>;
  /** Arm the global poller. Idempotent — a second call is a no-op. */
  startDropWatcher(): void;
  /** Offline collection upload + parked-collection unlock for the routes (#3336); absent without the ingest. */
  readonly offlineCollections?: OfflineCollectionsPort;
}

export function createDropFolder(deps: DropFolderDeps): DropFolder {
  const {
    store,
    options,
    hasAiProvider,
    getControl,
    recordImportFailure,
    dispatchNotify,
    resolveImportKind,
    ingestStreamed,
    ingestMacLoginItemBinary,
    ingestDiskFile,
    dropBatch,
    liveToolConfigs,
    resolveToolForExt,
    rawExtClaimed,
    runDropToolAndIngest,
    indexCaptureText,
    captureBuffers,
    flush,
  } = deps;

  const watchEnabled = (process.env.DFIR_DROP_ENABLED ?? "on").trim().toLowerCase() !== "off";
  const dropPollMs = Math.min(600, Math.max(2, Number(process.env.DFIR_DROP_POLL_S) || 10)) * 1000;
  const { maxBytes: dropMaxBytes, oversizeReason } = dropReadLimitsFromEnv(deps.dropWholeReadSafeBytes);
  const streamDropFile = createDropStreamer({
    ...{ resolveImportKind, ingestDiskFile, dropMaxBytes, admit: deps.admitImport }, // #2336, #3687
    ...{ veloSinkWired: () => !!options.bulkImportSink, store, stateStore: options.stateStore }, // #2705, #3894
  });
  const gzipDropFile = createGzipDropHandler(streamDropFile, deps.dropDiskLimits);
  const heldStore = huntHeldStoreFor(store);
  const stateDir = (caseId: string): string => store.stateDir(caseId);
  // An offline collection zip is checked first (#3336); its results over the cap stream (#3356).
  const { ingestVeloArtifactMap: ingestMap, ingestVeloArtifactFile: ingestFile } = deps;
  const offline = ingestMap && {
    ...{ stateDir, maxMemberBytes: dropMaxBytes, recordImportFailure, stagingRoot: stagingRoot(store) },
    ...{ ingestVeloArtifactMap: ingestMap, ...(ingestFile ? { ingestVeloArtifactFile: ingestFile } : {}) },
    ...{ secrets: options.collectorBuildSecrets, onParked: options.onDropStatus, store }, // #3901
    ...{ activityLogStore: options.activityLogStore, onActivity: options.onActivity }, // #3357
  };
  const handleHuntZip = withOfflineCollections(
    offline || null,
    createHuntZipHandler({
      ...{ dropMaxBytes, resolveImportKind, ingestStreamed, recordImportFailure },
      ...{ streamDropFile, stateDir, held: heldStore, freeSpace: deps.dropDiskLimits?.freeSpace }, // #2746
      ...{ store, stateStore: options.stateStore }, // #3901: a member resumed after a restart reuses its copy
    }),
  ); // #2714
  // #1866: keyed by (case id, generation), so a deleted case's sweep state never carries into a
  // same-id successor, and its late `finally` never clears the successor's scanning mark.
  const seen = new CaseKeyedMap<Map<string, { size: number; mtimeMs: number }>>(() => store.casesRoot);
  const scanning = new CaseKeyedSet(() => store.casesRoot);
  // A waiting raw-tool file gets one PENDING log line (pendingLogged) and one sweep (#3624), not one per poll.
  const pendingLogged = new CaseKeyedMap<Set<string>>(() => store.casesRoot);
  const parked = createDropParked(() => store.casesRoot, { ...deps, pendingLogged });
  const stuckFiles = createDropStuckTracker(() => store.casesRoot);
  const stuck = stuckFiles.stuck;
  const inFlight = createDropInFlight(store); // crash-loop guard (#2713)
  const linkReporter = createDropLinkReporter({ casesRoot: () => store.casesRoot, log: logLine }); // #2788
  const closedWaiting = createDropClosedWaiting(() => store.casesRoot, options.onDropStatus); // #3968
  const readWholeText = createDropWholeReader({
    maxBytes: dropMaxBytes,
    admit: deps.admitImport,
    earlyMarkBytes: deps.dropEarlyMarkBytes,
  }); // #2785

  // One admitted write (#1855): a tick for a case deleted meanwhile never recreates its folder.
  function ensureDropFolders(caseId: string): Promise<void> {
    const dropDir = dropDirOf(store, caseId);
    return store.withCaseWrite(dropDir, async () => {
      await mkdir(join(dropDir, DROP_PROCESSED), { recursive: true });
      await mkdir(join(dropDir, DROP_FAILED), { recursive: true });
      const readme = join(dropDir, DROP_README);
      try {
        await stat(readme);
      } catch {
        await writeFile(readme, DROP_README_TEXT, "utf8").catch(() => {
          /* best-effort */
        });
      }
    });
  }

  // Recursive walk of drop/, skipping the reserved subtrees + README + OS/sync junk (shouldIgnoreDropFile).
  // Symlinks and hardlinks are rejected here — see the file header for the threat model — and
  // collected into `links`, so the sweep can report each one once (#2788).
  async function listDropFiles(dropDir: string, links: DropLink[] = []): Promise<DropFileStat[]> {
    const out: DropFileStat[] = [];
    const walk = async (dir: string): Promise<void> => {
      let entries;
      try {
        entries = await readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const e of entries) {
        const full = join(dir, e.name);
        const rel = relative(dropDir, full);
        if (shouldIgnoreDropFile(rel)) continue;
        if (e.isDirectory()) {
          await walk(full); // a symlinked directory is not a directory dirent, so never followed
          continue;
        }
        if (!e.isFile() && !e.isSymbolicLink()) continue; // a symlink falls to the lstat refusal
        try {
          const st = await lstat(full);
          if (st.isSymbolicLink() || st.nlink > 1) {
            links.push({ relpath: rel, kind: st.isSymbolicLink() ? "symlink" : "hardlink" });
            continue;
          }
          out.push({ relpath: rel, size: st.size, mtimeMs: st.mtimeMs });
        } catch {
          /* vanished mid-walk */
        }
      }
    };
    await walk(dropDir);
    return out;
  }

  // Find a non-colliding destination (a re-dropped same-name file shouldn't clobber an earlier one).
  async function uniqueDest(path: string): Promise<string> {
    let candidate = path;
    const ext = extname(path);
    const stem = path.slice(0, path.length - ext.length);
    for (let n = 1; n < 1000; n++) {
      try {
        await stat(candidate);
      } catch {
        return candidate;
      } // ENOENT → free
      candidate = `${stem}_${n}${ext}`;
    }
    return candidate;
  }

  // A move is one admitted write (#1855): refused for a deleted or replaced case, never a new folder.
  // A failed move leaves a handled file in drop/, where the next stable poll would import it again;
  // both callers (the sweep and run-pending) get it remembered as stuck here (#2281).
  function moveDropFile(
    dropDir: string,
    relpath: string,
    ok: DropMoveTo,
    processed?: ProcessedVersion,
  ): Promise<void> {
    return store
      .withCaseWrite(dropDir, () => moveDropFileAdmitted(dropDir, relpath, dropMoveFolder(ok)))
      .catch(async (e: unknown) => {
        await stuckFiles.record(dropDir, relpath, ok, processed);
        throw e;
      });
  }

  async function moveDropFileAdmitted(dropDir: string, relpath: string, destFolder: string): Promise<void> {
    // FIRST, before the mkdir below: this is the one function that renames a file, and its relpath
    // is not only the walk's — run-pending feeds it from state/drop-status.json, which an imported
    // archive restores verbatim (#919). The schema drops an escaping entry at load; this is the
    // second layer, so no future writer of that file can reach a rename. It has to precede the
    // mkdir because mkdir(dirname(dest)) on a traversal relpath creates directories OUTSIDE drop/.
    if (!isSafeDropRelpath(relpath)) {
      throw new Error(`refused to move a path outside the drop folder (security): ${relpath}`);
    }
    const src = join(dropDir, relpath);
    const dest = await uniqueDest(join(dropDir, destFolder, relpath));
    await mkdir(dirname(dest), { recursive: true });
    try {
      // rename() operates on the directory entry itself, so it cannot follow a planted symlink to
      // somewhere else — but it must still refuse to FILE a link away as if it were evidence, and
      // the EXDEV fallback below reads content and does follow. A path-based lstat here could be
      // swapped before either call, so the guard is a descriptor: opened with O_NOFOLLOW, fstat'd,
      // and — on the fallback path — the very descriptor the copy reads from. Its size is taken
      // HERE, before the rename, so the fallback copy is bounded by what the file was when the
      // move began (#2270).
      const guard = await openNoFollow(src);
      try {
        const { size } = await guard.stat();
        try {
          await rename(src, dest);
        } catch (e) {
          if ((e as NodeJS.ErrnoException).code !== "EXDEV") throw e;
          await copyAcrossFilesystems(guard, src, dest, size);
        }
      } finally {
        await guard.close();
      }
    } catch (e) {
      if (e instanceof LinkGuardError) {
        throw new Error(`${e.kind} detected in drop folder — refused to move (security)`);
      }
      throw e;
    }
  }

  // Cross-filesystem move: stream the bytes of the descriptor already verified, never of the path,
  // with constant memory. The bound is the fstat size from the start of the move — deliberately NOT
  // DFIR_DROP_MAX_BYTES, because oversize files (failed into _failed/) and tool-handled raw inputs
  // (size-independent) must still move. A file that grew meanwhile is refused and left in place.
  async function copyAcrossFilesystems(
    guard: FileHandle,
    src: string,
    dest: string,
    size: number,
  ): Promise<void> {
    try {
      await copyHandleBounded(guard, dest, size);
    } catch (e) {
      if (e instanceof FileTooLargeError) {
        throw new Error("file changed size while being moved across filesystems — left in place (security)");
      }
      throw e;
    }
    await rm(src, { force: true });
  }

  // Ingest one dropped image as screenshot evidence: transcode to webp (imageLoader sends screenshots
  // as image/webp, so a dropped png/jpg must be honest on disk + wire), then run the SAME capture +
  // vision trigger as POST /captures. triggerType "navigation" forces a prompt flush.
  async function ingestDroppedImage(
    caseId: string,
    fullPath: string,
    name: string,
    mtimeMs: number,
  ): Promise<void> {
    const raw = await readDropFileBounded(fullPath, dropMaxBytes);
    let webp: Buffer;
    try {
      const sharp = (await import("sharp")).default;
      webp = await sharp(raw).webp().toBuffer();
    } catch (e) {
      throw new Error(`not a readable image: ${(e as Error).message}`);
    }
    const metadata = await ingestCapture(store, {
      caseId,
      timestamp: new Date(mtimeMs).toISOString(),
      url: `drop://${name}`,
      tabTitle: name,
      triggerType: "navigation",
      imageBase64: webp.toString("base64"),
    });
    const willAnalyze =
      !metadata.isDuplicate &&
      Boolean(options.pipeline) &&
      hasAiProvider() &&
      (await getControl(caseId)).enabled;
    options.onCapture?.(caseId);
    indexCaptureText(metadata);
    if (willAnalyze) {
      const buf = captureBuffers.get(caseId) ?? [];
      buf.push(metadata);
      captureBuffers.set(caseId, buf);
      void flush(caseId);
    }
  }

  async function processDropFile(
    caseId: string,
    dropDir: string,
    file: DropFileStat,
    // One memo per SWEEP, so a folder of 40 EVTX hashes the Sigma tree once rather than 40 times
    // (#721). It never outlives the sweep, so the custody record it feeds says "the rules as they
    // stood when this sweep began" — a boundary an analyst can state.
    cache: ToolRunCache,
    modelCall?: ModelCallHooks,
    onHuntProgress?: (p: HuntProgress) => void, // #2742: a hunt zip's result-file count
    retry?: DropRetry, // #3884: the copy an interrupted attempt of this file stored
  ): Promise<DropOutcome> {
    const full = join(dropDir, file.relpath);
    const name = basename(file.relpath);
    // One recorder per file attempt (#1736): detection, the importer's decisions, and the failure.
    const debug = createImportDebugRecorder();
    try {
      // The link guard travels WITH each read rather than preceding it: every read below goes
      // through storage/noFollowRead.ts, which opens with O_NOFOLLOW and reads from the descriptor
      // it just verified. Checking the path here and reading the path later left a window in which
      // a process sharing this folder could swap the approved file for a symlink and have an
      // arbitrary host file imported into the case as evidence. A hardlink is refused too — it is
      // invisible to a symlink check, and a legitimately-dropped file is always nlink === 1.
      // A LinkGuardError from any of them becomes a refusal in the catch below.
      //
      // A raw file an external tool handles (built-in EVTX/PCAP, or any extension a CUSTOM tool claims)
      // — can't be read as text. Run the configured tool against the on-disk file (size-independent, so
      // checked BEFORE the oversize cap), or surface it as pending so the dashboard offers "Run/Configure
      // <tool>". Auto-run is gated per-tool (#211). Images always go to the capture path, not here.
      const ext = extname(file.relpath).toLowerCase();
      // Sniff the head so an EXTENSIONLESS or hash-named sample (routine for malware) is still seen as
      // raw rather than read as text. Only the first 8 KB — the file may be gigabytes.
      let head: Buffer | undefined;
      try {
        head = await readHeadNoFollow(full, Math.min(8192, Math.max(0, file.size)));
      } catch (err) {
        // A planted link must REFUSE the file, not quietly degrade to extension-only guessing —
        // that would hand the path to a tool or the text reader anyway.
        if (err instanceof LinkGuardError) throw err;
        /* unreadable head → fall back to extension-only classification */
      }

      // A gzip file is binary to the classifier below, which would hand it to a tool: it is read here
      // instead, decompressed on read when it holds a cloud export (#2336), else beside itself.
      if (head && isGzipMagic(head))
        return await gzipDropFile(caseId, full, file.relpath, debug, false, retry);
      // A Velociraptor hunt export zip imports its members (#2714); any other zip routes as before.
      const hunt = isZipCandidate(file.relpath, head)
        ? await handleHuntZip({
            caseId,
            dropDir,
            fullPath: full,
            file,
            modelCall,
            onProgress: onHuntProgress,
          })
        : null;
      if (hunt) return hunt;

      // A macOS Background Task Management file (#1013) is the one binary this codebase natively
      // decodes — checked BEFORE the raw-tool-input routing below claims it, even if an operator has
      // a custom tool configured for `.btm`: the native importer is purpose-built for exactly this
      // artifact and is strictly more precise than an arbitrary external tool for this one format.
      // `detectBinaryImportKind` requires BOTH the filename pattern AND the real bplist00 magic, so
      // a foreign file merely named `*.btm` is never coerced. `head` can be undefined (unreadable
      // head, guarded above) — that case falls through to the existing extension-only path below,
      // unchanged from before this branch existed.
      if (head && detectBinaryImportKind(name, head)) {
        // The 8 KB head sniffed above is only enough to DETECT the format (name + magic bytes at
        // offset 0) — a real bookmark payload lives well past 8 KB, so ingestion needs the whole
        // file. Same no-follow + bounded-read shape composition/externalTools.ts already uses for
        // an untrusted drop-folder path; capped at min(the import-file cap, the PARSER's own 32 MiB
        // bound) — never DFIR_DROP_MAX_BYTES, which this branch never consults at all, so a mistaken
        // multi-GB `.btm` cannot force an oversized in-memory allocation before either check runs.
        let bytes: Buffer;
        try {
          bytes = await readDropFileBounded(full, Math.min(maxImportFileBytes(), MAX_INPUT_BYTES));
        } catch (err) {
          const reason = dropTooLargeReason(err, "macLoginItem"); // over the cap, or grew (#2834)
          if (reason === null) throw err;
          return { ok: false, reason };
        }
        // No analyzed-false branch here (unlike the text path below): this importer is fully
        // deterministic, with no AI-off gate to ever report through it (Ollama code review
        // finding — the ternary this replaced was dead code).
        const { result, resumed } = await ingestDropBinary(
          { store, stateStore: options.stateStore, ingestBinary: ingestMacLoginItemBinary },
          { caseId, bytes, name, debug, retry }, // #3901: a retry reuses the stored copy
        );
        return { ok: true, counts: result.counts, ...(resumed ? { resumed } : {}) };
      }

      // A raw file no text importer can read: a claimed extension, or anything the sniff says is binary.
      // NOT gated on options.toolRunner — that is the PROCESS SPAWNER, and SO-CRATES needs no spawner.
      // Gating here would drop a binary into the text path on a box with no local forensic binaries.
      if (classifyDropFile(file.relpath, head) === "raw-tool-input" || rawExtClaimed(ext)) {
        const configured = liveToolConfigs();
        // By extension, else SO-CRATES (it YARA-scans anything); shared with run-pending (#3636).
        const toolId = dropToolFor(ext, configured, resolveToolForExt);
        const cfg = toolId ? configured.get(toolId) : undefined;
        // A spawn tool additionally needs the process spawner; an HTTP tool does not.
        const runnable = !!cfg && cfg.autoRun && (cfg.transport === "http" || !!options.toolRunner);
        if (!toolId || !cfg || !runnable) {
          // Not runnable now → pending (banner). Do NOT move the file so a manual run can still act on it.
          return {
            ok: false,
            pending: {
              relpath: file.relpath,
              ext,
              suggestedTool: toolId ?? suggestedToolForExtension(ext),
              configured: !!toolId,
            },
          };
        }
        const run = await runDropToolAndIngest(caseId, toolId, full, {
          name,
          dropRelpath: file.relpath,
          cache,
          debug,
          retry, // #3901
        });
        // An HTTP tool has only been HANDED the file here; its verdicts land later (or the analysis
        // fails), so the sweep logs SUBMITTED and the job appends the outcome when it resolves.
        return run.submitted
          ? { ok: true, submitted: `handed to ${toolId}; verdicts land when analysis finishes` }
          : { ok: true, counts: run.counts, ...(run.resumed ? { resumed: run.resumed } : {}) };
      }
      if (isOversize(file.size, dropMaxBytes)) {
        // A cloud export or Plaso file streams from disk instead (#2336); anything else is refused.
        const streamed = await streamDropFile(caseId, full, file.relpath, debug, false, retry); // #3894
        if (streamed) return streamed;
        return { ok: false, reason: oversizeReason(file.size) }; // over the whole-read ceiling (#2813)
      }
      if (classifyDropFile(file.relpath) === "image") {
        await ingestDroppedImage(caseId, full, name, file.mtimeMs);
        return { ok: true };
      }
      const inParts =
        file.size >= WINLOG_MIN && (await streamDropFile(caseId, full, file.relpath, debug, true, retry));
      if (inParts) return inParts; // a large SIEM JSON Lines / Windows Event XML file reads in parts (#2823)
      const text = await readWholeText(caseId, full, file.size); // guarded before the read (#2785)
      if (!text.trim()) return { ok: false, reason: "empty file" };
      const kind = resolveImportKind(name, text, debug);
      // A named reason (#1302, #1308), or an Azure configuration snapshot set aside in _skipped/ (#3731).
      if (kind === "unknown") return unknownDropOutcome(caseId, name, text, debug);
      // asset=<HOST>/ declares the host (#1496); else a KAPE `<HOST>\<Category>\` folder is a candidate (#3610).
      const assetHost = dropImportHost(file.relpath);
      const { result: r, resumed } = await ingestDropText(
        { store, stateStore: options.stateStore, ingestStreamed },
        { caseId, kind, text, name, assetHost, modelCall, debug, retry },
      );
      if (!r.analyzed)
        return {
          ok: false,
          reason: "AI is off — saved as evidence but not analyzed; enable AI and re-import",
        };
      // A guessed SIEM import still imports; the sweep names it in drop-log.txt and drop-status (#1824).
      logSiemFallback(caseId, file.relpath, kind, debug);
      return {
        ok: true,
        counts: r.counts,
        ...(resumed ? { resumed } : {}),
        ...siemFallbackWarning(kind, debug),
      };
    } catch (err) {
      if (err instanceof LinkGuardError) {
        return { ok: false, reason: `${err.kind} detected in drop folder — refused to read (security)` };
      }
      // The listing-stat gate above passed, so the file changed size between the sweep and the read.
      const tooLarge = dropTooLargeReason(err, "whole"); // says "changed" when it only grew (#2834)
      if (tooLarge !== null) return { ok: false, reason: tooLarge };
      if (err instanceof DropReadDeferredError) return { ok: false, deferred: err.message }; // #2785
      recordImportFailure(caseId, "drop", name, err, debug);
      return { ok: false, reason: (err as Error)?.message ?? String(err) };
    }
  }

  async function scanCaseDrops(caseId: string): Promise<void> {
    if (scanning.has(caseId)) return; // a previous sweep of this case is still running
    // #1920: the sweep holds the case against an archive while it reads and imports; while an archive
    // holds the case, the files stay in drop/ and the next poll sweeps them.
    let releaseAdmission: () => void;
    try {
      releaseAdmission = admitIngest(store.casesRoot, caseId);
    } catch (err) {
      if (!(err instanceof CaseArchivingError)) throw err;
      logLine(`[drop] ${caseId}: sweep deferred — ${err.message}`);
      return;
    }
    scanning.add(caseId);
    // Surface the auto-import sweep as a background job (registered below once we know files are
    // ready) so the dashboard Jobs panel shows drop-folder activity, exactly like a manual /import (#225).
    let job: RegisteredJob | undefined;
    try {
      const meta = await store.getCaseMeta(caseId).catch(() => null);
      const dropDir = dropDirOf(store, caseId);
      // Never auto-import into a closed or archived case (parity with /import); dashboards hear when its waiting files change (#3968)
      if (await closedWaiting.holds(caseId, meta?.status, dropDir)) return;
      await ensureDropFolders(caseId);
      const links: DropLink[] = [];
      const listing = await listDropFiles(dropDir, links);
      await linkReporter.report(caseId, dropDir, links);
      const settled = selectReadyFiles(listing, seen.get(caseId) ?? new Map());
      const nextSeen = settled.nextSeen;
      seen.set(caseId, nextSeen);
      const unstuck = excludeStuck(settled.ready, listing, stuck.get(caseId) ?? new Map());
      const nextStuck = unstuck.nextStuck;
      stuck.set(caseId, nextStuck);
      await stuckFiles.retry(dropDir, nextStuck, moveDropFile);
      // A hunt export imports one copy per artifact; the rest moves to _skipped/ (#2714).
      await clearStaging(dropDir);
      await pruneHuntZipLedgers(store.stateDir(caseId), listing).catch(() => undefined);
      const holds = {
        store: heldStore,
        caseId,
        dropDir,
        resolveImportKind: (n: string, t: string) => resolveImportKind(n, t),
      };
      const prepared = await prepareHuntDrops({
        ...{ dropDir, listing, ready: unstuck.ready, stuck: nextStuck },
        skipMove: (rel) =>
          store.withCaseWrite(dropDir, () => moveDropFileAdmitted(dropDir, rel, DROP_SKIPPED)),
        hold: (plan) => holdFolderPlan(holds, plan, listing), // over the size limits → _held/ (#2755)
      });
      const ready = await applyDropHolds(holds, prepared);
      // A batch a crash interrupted gets its settle before anything else imports (#2540).
      await dropBatch
        ?.recoverDropBatch(caseId)
        .catch((e: unknown) => logLine(`[drop] batch recovery failed: ${(e as Error).message}`));
      const park = await parked.check(caseId, ready, dropDir); // routes read now; gone rows pruned (#3635)
      if (ready.length === 0 || park.skip) return;

      // One "import" job per sweep, not cancellable: mixed importers thread no abort signal and an imported
      // file can't be un-imported. modelCallSignal (#1629/#1601): the row names the model once one runs.
      job = options.jobManager?.register({
        caseId,
        kind: "import",
        label: `drop import (${ready.length} file${ready.length === 1 ? "" : "s"})`,
        files: ready.map((f) => f.relpath),
        modelCallSignal: true,
      });
      if (job) await job.ready;
      const sweepJob = job;
      const modelCall: ModelCallHooks | undefined = sweepJob && {
        ...(sweepJob.signal ? { signal: sweepJob.signal } : {}),
        beforeModelRun: (kind: string) =>
          options.jobManager?.pinModel(sweepJob.jobId, { kind: "import", parameters: { kind } }),
      };
      const runCache = createToolRunCache();
      // Sorted by relpath, small same-importer files batched (#2540, composition/dropBatch.ts). A hunt
      // zip counts as its result files once its handler knows them (#2742).
      const count =
        sweepJob &&
        createSweepProgress({
          relpaths: ready.map((f) => f.relpath),
          startedAt: new Date().toISOString(),
          report: (done, total, detail, step) =>
            options.jobManager?.progress(sweepJob.jobId, done, total, detail, step),
        });
      const recorder = createSweepRecorder({
        caseId,
        dropDir,
        ...(options.dropStatusStore ? { statusStore: options.dropStatusStore } : {}),
        loggedPending: pendingLogged.get(caseId) ?? new Set<string>(),
        setLoggedPending: (next) => pendingLogged.set(caseId, next),
        ...(options.onDropStatus ? { onDropStatus: options.onDropStatus } : {}),
        log: logLine,
      });
      const tally = await runDropSweep(ready, {
        caseId,
        dropDir,
        processFile: (file, retry) =>
          processDropFile(
            caseId,
            dropDir,
            file,
            runCache,
            modelCall,
            (p) => count?.hunt(file.relpath, p),
            retry,
          ),
        moveDropFile,
        forget: (relpath) => {
          nextSeen.delete(relpath);
          pendingLogged.get(caseId)?.delete(relpath);
        },
        progress: (relpath) => count?.fileDone(relpath),
        resolveImportKind,
        recordImportFailure: (name, err, debug) => recordImportFailure(caseId, "drop", name, err, debug),
        ...(dropBatch ? { dropBatch, textSniff: { maxBytes: dropMaxBytes, rawExtClaimed } } : {}), // #3676
        onRecorded: recorder.flush,
        inFlight, // #2713
        ...dropActivityHook(caseId, options), // #3368: each finished import's activity entry
      });
      const { imported, failed, pendingRawInputs, skipped = [] } = tally;
      if (job) await options.jobManager?.finish(job.jobId);
      if (!imported.length && !failed.length && !pendingRawInputs.length && !skipped.length)
        return parked.forget(caseId);
      // Per-file writes already happened in the sweep; this settles anything left (a pending file).
      await recorder.flush(tally);
      await parked.record(caseId, park, pendingRawInputs); // after the banner write it checks

      logLine(
        `[drop] ${caseId}: ${imported.length} imported, ${failed.length} failed, ${skipped.length} skipped`,
      );
      notifyDropSweep(dispatchNotify, caseId, tally); // #2978: under the channel's imports toggle
    } catch (err) {
      // A sweep-level failure (listing/meta/store I/O) must terminate the job — a job stuck "running"
      // forever is a worse UI bug than the original invisibility. No-op if it already finished.
      if (job) await options.jobManager?.fail(job.jobId, err);
      notifyDropSweepFailed(dispatchNotify, caseId, err);
      throw err;
    } finally {
      scanning.delete(caseId);
      releaseAdmission();
    }
  }

  let dropTimer: NodeJS.Timeout | null = null;
  async function pollDropFolders(): Promise<void> {
    try {
      // #1855: each case's sweep is work of the incarnation just listed, not of whichever exists later.
      for (const c of await store.listCases())
        await runInCaseScope(store.casesRoot, c.caseId, () => scanCaseDrops(c.caseId), generationOf(c));
    } catch (e) {
      logLine(`[drop] poll error: ${(e as Error).message}`);
    } finally {
      // Re-arm in `finally`, so a sweep that threw does not silently end the watcher for the
      // lifetime of the process. tests/server/timerLifecycle.test.ts pins this.
      dropTimer = setTimeout(() => {
        void pollDropFolders();
      }, dropPollMs);
      dropTimer.unref();
    }
  }

  function startDropWatcher(): void {
    if (dropTimer) return;
    logLine(
      `[drop] watching evidence drop folders (poll every ${dropPollMs / 1000}s, cap ${Math.round(dropMaxBytes / 1048576)} MB)`,
    );
    dropTimer = setTimeout(() => {
      void pollDropFolders();
    }, dropPollMs);
    dropTimer.unref();
  }

  return {
    watchEnabled,
    seen,
    scanning,
    pendingLogged,
    stuck,
    ensureDropFolders,
    moveDropFile,
    fingerprintDropFile: stuckFiles.fingerprint,
    scanCaseDrops,
    startDropWatcher,
    ...(ingestMap ? { offlineCollections: offlineCollectionsPort(watchEnabled) } : {}),
  };
}
