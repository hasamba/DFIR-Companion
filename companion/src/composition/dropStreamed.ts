/**
 * The drop folder's streamed branch (#2336), kept beside composition/dropFolder.ts so that file
 * stays under its size limit. A gzip file, or a file over DFIR_DROP_MAX_BYTES, is sniffed through
 * an O_NOFOLLOW descriptor verified by fstat (storage/noFollowRead.ts), gzip-aware as Import-from-
 * path sniffs, and a cloud audit export or Plaso super-timeline is streamed from that same
 * descriptor instead of being read whole or refused. A cloud kind streams whenever the alternative
 * is a refusal — gzip, or over the drop cap — not only past the routes' 32 MB threshold. A gzip of
 * any other kind gets the routes' own GZIP_ONLY_CLOUD refusal here; a top-level drop file is then
 * decompressed beside itself instead (composition/dropGunzip.ts), a hunt-zip member stays refused. A Velociraptor JSON Lines export over
 * the drop cap streams the same way (#2705); any other Velociraptor shape keeps the oversize refusal.
 * So does a Hayabusa JSON Lines timeline over the drop cap (#3594). A retry after a restart re-imports
 * the copy its interrupted attempt stored when the bytes still match it (#3894, dropRetryCopy.ts).
 */
import { basename, resolve } from "node:path";
import { createImportDebugRecorder, type ImportDebugRecorder } from "../analysis/importDebug.js";
import type { FileHandle } from "node:fs/promises";
import { isGzipMagic } from "../analysis/cloudStreamReader.js";
import { isStreamKind } from "../analysis/ingest/cloudStreamProviders.js";
import { assetHostFromDropRelpath } from "../analysis/assetHost.js";
import { openNoFollow } from "../storage/noFollowRead.js";
import { sniffImportFileHeadDetail } from "../routes/importFileHead.js";
import { GZIP_ONLY_CLOUD, diskKind, readsFromDisk } from "../routes/importCloudStream.js";
import { decideVeloDiskStream, veloDiskStreamThreshold } from "../routes/importVeloStream.js";
import { decideHayabusaDiskStream, decideWindowsLogDiskStream } from "../routes/importWindowsLogStream.js";
import { CLOUD_STREAM_MIN_BYTES } from "../analysis/cloudStreamLimits.js";
import { logSiemFallback } from "../routes/importDebugEmit.js";
import { siemFallbackWarning } from "../routes/importNotes.js";
import type { IngestDiskFile, OnDiskEvidenceStored } from "./importIngestDisk.js";
import type { CaseStore } from "../storage/caseStore.js";
import type { StateStore } from "../analysis/stateStore.js";
import {
  forensicEventsFrom,
  logDropResumed,
  reusableCopyStreamed,
  type DropResumed,
  type DropRetry,
} from "./dropRetryCopy.js";
import type { ImportCounts } from "../analysis/importNotification.js";
import { gunzipBesideDrop } from "./dropGunzip.js";
import { ImportMemoryRefusedError, type ImportAdmissionHint } from "../analysis/importMemoryGuard.js";
import { streamedImportHint } from "../routes/importWindowsLogStream.js";
import type { FreeSpaceProbe } from "./dropDiskBudget.js";

export { isGzipMagic };

/** At or above this size an under-cap drop file is offered to the streamer first (#2823). */
export const WINLOG_MIN = CLOUD_STREAM_MIN_BYTES;

export interface StreamedDropResult {
  ok: boolean;
  reason?: string;
  warning?: string;
  /** The import's settled counts (#2982); absent when unknown. */
  counts?: ImportCounts;
  /** Accepted but not imported yet: what happens next (a decompressed gzip imports on the next sweep). */
  submitted?: string;
  /** A gzip of a kind that does not stream: refused here, decompressed by createGzipDropHandler. */
  gzipNotStreamed?: true;
  /** Not started: memory is held by other imports, so the file waits in drop/ for the next sweep (#3687). */
  deferred?: string;
  /** A retry after a restart that reused the interrupted attempt's stored copy (#3894). */
  resumed?: DropResumed;
}

export interface DropStreamerDeps {
  resolveImportKind: (filename: string, text: string, debug?: ImportDebugRecorder) => string;
  ingestDiskFile: IngestDiskFile;
  dropMaxBytes: number;
  /** Whether the batched Velociraptor importer's stores are wired — a large JSON Lines export streams only then (#2705). */
  veloSinkWired?: () => boolean;
  /** The import memory guard, asked before the evidence copy is stored (#3687); absent → not asked. */
  admit?: (caseId: string, hint: ImportAdmissionHint) => Promise<() => void>;
  /** Where a retry's recorded copy lives (#3894); absent → a retry always stores a new copy. */
  store?: Pick<CaseStore, "importsDir">;
  /** Counts the rows a reused copy already put in the case, for the activity entry (#3894). */
  stateStore?: Pick<StateStore, "queryForensicTimeline">;
}

/**
 * A memory refusal while other imports hold reservations, before anything is stored: the file is
 * deferred, not failed — memory frees once they finish — and no evidence copy is saved for an
 * attempt that never ran (#3687). Any other refusal is thrown, so it fails the file.
 */
async function memoryDeferral(
  admit: DropStreamerDeps["admit"],
  caseId: string,
  hint: ImportAdmissionHint,
): Promise<string | undefined> {
  if (!admit) return undefined;
  try {
    (await admit(caseId, hint))();
    return undefined;
  } catch (err) {
    if (err instanceof ImportMemoryRefusedError && err.othersReserved)
      return `waiting for other imports to finish (${err.message})`;
    throw err;
  }
}

/** Null: not a kind that streams (and not gzip) — the caller takes its usual path. */
export type StreamDropFile = (
  caseId: string,
  fullPath: string,
  relpath: string,
  debug: ImportDebugRecorder,
  /** An under-cap file (#2823): only a SIEM JSON Lines / Windows Event XML export streams; else null. */
  windowsLogOnly?: boolean,
  /** The crash guard's record of an interrupted attempt of this file (#3894). */
  retry?: DropRetry,
) => Promise<StreamedDropResult | null>;

export function createDropStreamer(deps: DropStreamerDeps): StreamDropFile {
  const { resolveImportKind, ingestDiskFile, dropMaxBytes } = deps;
  const veloSinkWired = deps.veloSinkWired ?? (() => false);
  const winlogThreshold = Math.min(CLOUD_STREAM_MIN_BYTES, dropMaxBytes);
  type IngestArgs = {
    kind: string;
    handle: FileHandle;
    name: string;
    relpath: string;
    debug: ImportDebugRecorder;
    retry?: DropRetry;
  };
  /** The disk import, reusing an interrupted attempt's verified copy when there is one (#3894). */
  async function importFile(caseId: string, a: IngestArgs, assetHost?: string) {
    if (!a.retry) return { r: await ingestDiskFile(caseId, a.kind, a.handle, a.name, assetHost, a.debug) };
    const retry = a.retry;
    const reuse = deps.store && (await reusableCopyStreamed(deps.store, caseId, retry.prior, a.handle));
    const priorEvents = reuse ? await forensicEventsFrom(deps.stateStore, caseId, reuse.name) : 0;
    if (reuse) logDropResumed(caseId, a.name, reuse, priorEvents);
    const record: OnDiskEvidenceStored = ({ storedName, seq, importedAt, sha256 }) =>
      retry.record({ name: storedName, seq, importedAt, sha256 });
    const reused = reuse
      ? { storedName: reuse.name, seq: reuse.seq, importedAt: reuse.importedAt }
      : undefined;
    const r = await ingestDiskFile(caseId, a.kind, a.handle, a.name, assetHost, a.debug, record, reused);
    return reuse ? { r, resumed: { storedName: reuse.name, priorEvents } } : { r };
  }
  async function ingest(caseId: string, a: IngestArgs): Promise<StreamedDropResult> {
    const { size } = await a.handle.stat();
    const deferred = await memoryDeferral(deps.admit, caseId, streamedImportHint(a.kind, size));
    if (deferred) return { ok: false, deferred };
    const assetHost = assetHostFromDropRelpath(a.relpath) || undefined;
    const { r, resumed } = await importFile(caseId, a, assetHost);
    logSiemFallback(caseId, a.relpath, a.kind, a.debug); // a guessed SIEM import, as the text path names it (#1824)
    const warning = [...r.disclosure, siemFallbackWarning(a.kind, a.debug).warning ?? ""].filter(Boolean);
    const counts = r.counts ? { counts: r.counts } : {};
    return {
      ok: true,
      ...counts,
      ...(warning.length ? { warning: warning.join(" ") } : {}),
      ...(resumed ? { resumed } : {}),
    };
  }
  return async (caseId, fullPath, relpath, debug, windowsLogOnly = false, retry) => {
    const name = basename(relpath);
    const handle = await openNoFollow(fullPath);
    try {
      const { sample, gzip } = await sniffImportFileHeadDetail(handle);
      const bare = name.replace(/\.gz$/i, "");
      const { size } = await handle.stat();
      // An under-cap file only asks whether it streams: the whole read detects it again if not.
      const kind = diskKind(
        resolveImportKind(bare, sample, windowsLogOnly ? createImportDebugRecorder() : debug),
        gzip || size > dropMaxBytes,
      );
      // A large SIEM JSON Lines / Windows Event XML export reads in parts, not whole (#2823).
      const winlog = await decideWindowsLogDiskStream({ kind, handle, size, gzip }, winlogThreshold);
      if (windowsLogOnly) {
        if (!winlog) return null; // the under-cap whole read stays as it was
        resolveImportKind(bare, sample, debug); // this attempt's detection decision
        return await ingest(caseId, { kind, handle, name, relpath, debug, retry });
      }
      // A Velociraptor JSON Lines file streams whenever the alternative is a refusal at the drop cap (#2705).
      const veloThreshold = Math.min(veloDiskStreamThreshold(), dropMaxBytes);
      const velo = await decideVeloDiskStream(
        { kind, handle, size, gzip, sinkWired: veloSinkWired() },
        veloThreshold,
      );
      if (velo.refuse) return { ok: false, reason: velo.refuse };
      // A Hayabusa JSON Lines timeline over the drop cap reads line by line (#3594) — a held hunt-wide
      // Velociraptor Hayabusa result is always over it at the default limits.
      const hayabusa = await decideHayabusaDiskStream({ kind, handle, size, gzip }, dropMaxBytes);
      const streams =
        velo.streams ||
        winlog ||
        hayabusa ||
        readsFromDisk(kind, size, gzip) ||
        (isStreamKind(kind) && size > dropMaxBytes);
      if (!streams) return gzip ? { ok: false, reason: GZIP_ONLY_CLOUD, gzipNotStreamed: true } : null;
      return await ingest(caseId, { kind, handle, name, relpath, debug, retry });
    } finally {
      await handle.close().catch(() => undefined);
    }
  };
}

/** What the drop folder may write to disk when it decompresses or extracts; tests lower or inject these. */
export interface DropDiskLimits {
  /** The most a dropped gzip may decompress to (default DROP_GUNZIP_MAX_BYTES). */
  gunzipMaxBytes?: number;
  /** Free space on the disk written to (#3673; default statfs). */
  freeSpace?: FreeSpaceProbe;
}

/**
 * The gzip-head case of a top-level drop file: always answered here, never handed to a tool as a
 * raw binary. A cloud export streams; any other gzip is decompressed beside itself for the next sweep.
 */
export function createGzipDropHandler(
  stream: StreamDropFile,
  limits: DropDiskLimits = {},
  /** The decompressed file, once it is in drop/ (#4334). */
  onPublished?: (caseId: string, dropDir: string, path: string) => Promise<void>,
): (...args: Parameters<StreamDropFile>) => Promise<StreamedDropResult> {
  return async (caseId, fullPath, relpath, debug, _windowsLogOnly, retry) => {
    const r = await stream(caseId, fullPath, relpath, debug, false, retry); // a cloud gzip may reuse its copy (#3894)
    if (r && !r.gzipNotStreamed) return r;
    // fullPath is drop/<relpath>: climbing one level per relpath segment gives drop/ back.
    const dropDir = resolve(fullPath, ...relpath.split(/[\\/]/).map(() => ".."));
    const { published, ...result } = await gunzipBesideDrop(
      dropDir,
      fullPath,
      limits.gunzipMaxBytes,
      limits.freeSpace,
    );
    if (published) await onPublished?.(caseId, dropDir, published);
    return result;
  };
}
