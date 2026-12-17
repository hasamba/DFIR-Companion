import { stat, type FileHandle } from "node:fs/promises";
import type { InvestigationState } from "../analysis/stateTypes.js";
import { CLOUD_STREAM_MIN_BYTES } from "../analysis/cloudStreamLimits.js";
import type { ImportAdmissionHint } from "../analysis/importMemoryGuard.js";
import type { WindowsLogStreamKind } from "../analysis/ingest/windowsLogFileImport.js";
import { probeSiemJsonLinesHead } from "../analysis/siemJsonLinesFile.js";
import { hasUtf16Bom } from "../analysis/streamedTextFile.js";
import { formatImportCancelled, formatImportMerged, formatImportStart } from "../logging/importLog.js";
import type { ImportBase } from "./context.js";
import type { SettleContext } from "./routeSettleDeps.js";
import { emitImportDebug } from "./importDebugEmit.js";
import { withImportPreGrade } from "../analysis/importPreGrade.js";

/**
 * A large SIEM / EDR JSON Lines export or Windows Event XML export, read from the stored evidence file
 * in parts instead of as one string (#2823) — the twin of importVeloFileLogged. These two whole-text
 * importers measured a peak that followed the FILE: about 0.9 GB above the idle server for a 100 MB
 * SIEM file kept at 2,000 rows (#2814).
 *
 * A file streams when it can without changing what is imported: 32 MB or more (the cloud exports'
 * threshold; the drop folder passes its own cap when that is lower, since there the alternative is a
 * refusal), not gzip, not UTF-16, and for SIEM a JSON Lines head (probeSiemJsonLinesHead). Anything else
 * of these two kinds is still read whole — and its caller charges the guard for the file's size
 * (`windowsLogWholeReadHint`). Every other kind is untouched.
 */

// The kinds that stream at 32 MB and whose whole read is charged by size: SIEM and EVTX XML only.
// Azure DNS query logs (#3691) and Azure traffic analytics (#3693) stream on the same terms as SIEM JSON Lines.
const STREAM_KINDS: ReadonlySet<string> = new Set<WindowsLogStreamKind>([
  "siem",
  "evtxxml",
  "azuredns",
  "azuretraffic",
]);
// Every kind importWindowsLogFile reads from disk — a streamed run and its resume (#3594: Hayabusa
// JSON Lines over the whole-read cap, decided by decideHayabusaDiskStream).
const DISK_KINDS: ReadonlySet<string> = new Set<WindowsLogStreamKind>([
  "siem",
  "evtxxml",
  "hayabusa",
  "azuredns",
  "azuretraffic",
]);

export function isWindowsLogStreamKind(kind: string): kind is WindowsLogStreamKind {
  return DISK_KINDS.has(kind);
}

/**
 * A Hayabusa JSON Lines timeline over `cap` (the caller's whole-read cap: DFIR_DROP_MAX_BYTES in the
 * drop folder, DFIR_MAX_IMPORT_FILE_MB for Import-from-path) reads from disk instead of being refused
 * (#3594). Only when the alternative is a refusal, so an under-cap file keeps the whole read it had.
 * Not gzip, not UTF-16, and a JSON Lines head: a CSV timeline, one JSON document or a pretty-printed
 * `json-timeline` keeps the refusal.
 */
export async function decideHayabusaDiskStream(
  a: { kind: string; handle: FileHandle; size: number; gzip: boolean },
  cap: number,
): Promise<boolean> {
  if (a.kind !== "hayabusa" || a.gzip || a.size <= cap) return false;
  return probeSiemJsonLinesHead(a.handle); // UTF-16 answers false
}

/** Whether a stored upload of `kind` streams from disk, decided on the handle the path guard judged. */
export async function decideWindowsLogDiskStream(
  a: { kind: string; handle: FileHandle; size: number; gzip: boolean },
  threshold = CLOUD_STREAM_MIN_BYTES,
): Promise<boolean> {
  if (!STREAM_KINDS.has(a.kind) || a.gzip || a.size < threshold) return false;
  if (await hasUtf16Bom(a.handle)) return false;
  return a.kind === "evtxxml" || (await probeSiemJsonLinesHead(a.handle)); // SIEM / Azure DNS / Azure traffic: JSON Lines
}

/**
 * The guard's hint for a file that is read whole: for these two kinds the file's size is charged too
 * (analysis/importMemoryGuard.ts), since their memory follows the file. Every other kind: the size alone.
 */
/**
 * The guard's hint for an import read from disk. A streamed Hayabusa timeline keeps every record until
 * it is aggregated, so its memory follows the file like a whole read (#3594): charged by size. Every
 * other streamed kind holds far less than its file and passes the size alone, as before.
 */
export function streamedImportHint(kind: string, bytes: number): ImportAdmissionHint {
  return kind === "hayabusa" ? { incomingBytes: bytes, wholeRead: true } : { incomingBytes: bytes };
}

export function windowsLogWholeReadHint(kind: string, bytes: number): ImportAdmissionHint {
  return STREAM_KINDS.has(kind) ? { incomingBytes: bytes, wholeRead: true } : { incomingBytes: bytes };
}

export async function importWindowsLogFileLogged(
  ctx: SettleContext,
  caseId: string,
  kind: WindowsLogStreamKind,
  storedPath: string,
  storedName: string,
  base: ImportBase,
): Promise<InvestigationState> {
  const { serverLogger: log, options } = ctx;
  if (!options.pipeline) throw new Error("pipeline is not configured");
  const bytes = await stat(storedPath)
    .then((s) => s.size)
    .catch(() => undefined);
  log.info(formatImportStart({ caseId, label: storedName, kind, bytes }), { caseId });
  const startedAt = Date.now();
  try {
    const pipeline = options.pipeline;
    const run = () =>
      pipeline.importWindowsLogFile(caseId, kind, storedPath, {
        label: base.label,
        idPrefix: base.idPrefix,
        importedAt: base.importedAt,
        minSeverity: base.minSeverity,
        debug: base.debug,
        signal: base.signal,
        onProgress: base.onProgress,
        onParseProgress: base.onParseProgress,
        startBatch: base.startBatch,
        // The analyst-declared host, as the whole-text Hayabusa dispatch passes it (#3594); SIEM and
        // EVTX XML ignore it there too.
        ...(base.assetHost ? { assetHost: base.assetHost } : {}),
        ...(base.fromVelociraptor ? { fromVelociraptor: true } : {}),
      });
    // Azure DNS cuts with its own cap, so its large-file read grades with the tagger's rules first, as
    // its whole-text import does (#3746). The other disk kinds keep their path (importPreGrade.ts).
    const state = await (kind === "azuredns" ? withImportPreGrade(options.taggerStore, run) : run());
    log.info(formatImportMerged(caseId, storedName, Date.now() - startedAt), { caseId });
    emitImportDebug(caseId, base.debug, "parsed"); // as dispatchImport: the caller still settles
    return state;
  } catch (err) {
    if ((err as Error).name === "AbortError") {
      log.info(formatImportCancelled(caseId, storedName, Date.now() - startedAt), { caseId });
      emitImportDebug(caseId, base.debug, "cancelled");
    }
    throw err;
  }
}
