/**
 * The drop folder's streamed import (#2336): a cloud audit export or a Plaso super-timeline that is
 * gzip, or too large to read as one string, imported the way Import-from-path imports it — by
 * streaming from the stored evidence copy, never from a decoded string.
 *
 * The stored copy is written from the handle the sweep opened with O_NOFOLLOW and verified by fstat
 * (storage/noFollowRead.ts), so the link guard and the custody hash cover the very bytes imported;
 * the drop path is never opened a second time. The run is the routes' own runDiskImport, so a
 * streamed drop file and a streamed upload share their importer, log lines, pre-grading and
 * disclosure. The rest mirrors ingestStreamed (composition/importIngest.ts): one import writer per
 * case, the settle seam, the known-good auto-marks and a background re-synthesis — minus the AI-off
 * gate, which no streamed kind needs (none of them makes a model call).
 */
import type { FileHandle } from "node:fs/promises";
import { join } from "node:path";
import type { DemoteOptions } from "../analysis/gradeMark.js";
import { statusFromStore, withIngestAdmission } from "../analysis/caseIngestAdmission.js";
import { createImportDebugRecorder, type ImportDebugRecorder } from "../analysis/importDebug.js";
import {
  captureImportBaseline,
  releaseImportBaseline,
  type ImportBaseline,
} from "../analysis/importBaseline.js";
import { recordStreamedRun } from "./importStreamedFollowUp.js";
import type { ImportRunContext } from "../routes/importRunRecorder.js";
import type { ImportLock } from "../analysis/importLock.js";
import { createSuperEvictionTally } from "../analysis/superTimelineStore.js";
import type { ForensicEvent } from "../analysis/stateTypes.js";
import { getServerLogger } from "../logging/serverLogger.js";
import type { CaseStore } from "../storage/caseStore.js";
import type { ImportBase, ReusedEvidence } from "../routes/context.js";
import { runDiskImport, streamedImportMeta } from "../routes/importCloudStream.js";
import { streamedImportHint } from "../routes/importWindowsLogStream.js";
import type { AppOptions } from "./appOptions.js";
import type { ImportCounts } from "../analysis/importNotification.js";
import { settleStreamedImport, type StreamedSettleDeps } from "./importIngestSettle.js";
import type { SettledImport } from "../analysis/servedFetchPromote.js";
import { recordImportRows } from "../storage/importRowsLog.js";

export interface DiskIngestDeps {
  runCtx?: ImportRunContext; // records the drop's run; a harness without one records none
  store: CaseStore;
  options: AppOptions;
  importLock: ImportLock;
  runStateExclusive: <T>(caseId: string, fn: () => Promise<T>) => Promise<T>;
  demoteForensic: (caseId: string, opts?: DemoteOptions) => Promise<ForensicEvent[]>;
  settleDeps: StreamedSettleDeps;
  /** The whitelist / NSRL / deobfuscation auto-marks and the background re-synthesis. */
  /** What the import was and added, when known (#3921 reads the kind, #3931 the added rows). */
  afterImport: (caseId: string, imported?: SettledImport) => Promise<void>;
}

export interface DiskIngestResult {
  storedName: string;
  addedEvents: number;
  addedIocs: number;
  /** The streamed import's disclosure sentences (budgets reached, gzip read), for drop-log.txt. */
  disclosure: string[];
  /** The settled counts, for the drop sweep's message; absent when the settle was not seen (#2982). */
  counts?: ImportCounts;
}

/** The copy a streamed import stored, with its SHA-256 (#3894: a drop retry records it). */
export type OnDiskEvidenceStored = (stored: ReusedEvidence & { sha256: string }) => Promise<void>;

export type IngestDiskFile = (
  caseId: string,
  kind: string,
  handle: FileHandle,
  originalName: string,
  assetHost?: string,
  debug?: ImportDebugRecorder,
  onEvidenceStored?: OnDiskEvidenceStored, // #3894: called once a NEW copy is stored and indexed
  reuse?: ReusedEvidence, // #3894: re-import this stored copy — no new copy, custody record or index line
) => Promise<DiskIngestResult>;

interface StoredCopy {
  storedName: string;
  seq: number;
  importedAt: string;
  path: string;
  bytes: number;
}

export function createDiskIngest(deps: DiskIngestDeps): IngestDiskFile {
  const { store, options, importLock } = deps;
  const statusOf = statusFromStore(store);
  const diskCtx = {
    options,
    store,
    runStateExclusive: deps.runStateExclusive,
    serverLogger: getServerLogger(),
    demoteForensic: deps.demoteForensic,
  };
  const baselineOf = async (caseId: string): Promise<ImportBaseline | null> =>
    options.stateStore
      ? captureImportBaseline(options.stateStore, caseId, {
          markGrade: options.superTimelineStore ? true : undefined,
        }).catch(() => null) // #2909
      : null;

  async function admitted(
    caseId: string,
    kind: string,
    handle: FileHandle,
    originalName: string,
    assetHost?: string,
    debug: ImportDebugRecorder = createImportDebugRecorder(),
    onEvidenceStored?: OnDiskEvidenceStored,
    reuse?: ReusedEvidence,
  ): Promise<DiskIngestResult> {
    if (!options.pipeline) throw new Error("AI pipeline not configured");
    options.onImport?.(caseId);
    const { storedName, seq, importedAt, ...saved } = reuse
      ? await reusedCopy(caseId, handle, reuse)
      : await storeCopy(caseId, handle, originalName, onEvidenceStored);
    const status = (detail: string): void =>
      options.onAiStatus?.(caseId, {
        status: "analyzing",
        phase: "extracting",
        at: new Date().toISOString(),
        detail,
      });
    status(`importing (${kind}) by streaming`);
    const base: ImportBase = {
      label: storedName,
      idPrefix: `${seq}`,
      importedAt,
      debug,
      superEvictions: createSuperEvictionTally(), // a batched Velociraptor file's cap report (#2831)
      onProgress: (done, total) => status(`${kind} import — ${done}/${total}`),
      ...(assetHost ? { assetHost } : {}),
    };
    let disclosure: string[] = [];
    let added: SettledImport["added"]; // #3931: the settle's added rows, for the served-fetch trigger
    const sink = (a: SettledImport["added"]) => (added = a);
    const counts = await importLock.runSized(caseId, streamedImportHint(kind, saved.bytes), async () => {
      const baseline = await baselineOf(caseId);
      try {
        await runDiskImport(diskCtx, kind, caseId, saved.path, storedName, base);
        await recordImportRows(store, caseId, seq, debug.summary().counts); // #2790
        options.onAiStatus?.(caseId, { status: "idle", at: new Date().toISOString() });
        const streamMeta = streamedImportMeta(caseId, storedName);
        disclosure = streamMeta.streamDisclosure ?? [];
        const settled = await settleStreamedImport(deps.settleDeps, {
          caseId,
          kind,
          storedName,
          baseline,
          streamMeta,
          superEvictions: base.superEvictions,
          sink,
          debug,
          recordSuperOnly: true, // only the drop folder streams from disk here
        });
        const path = "deterministic" as const; // no streamed reader calls a model
        if (deps.runCtx)
          await recordStreamedRun(deps.runCtx, {
            ...{ caseId, kind, storedName, baseline, startedAt: importedAt, path },
            minSeverity: undefined,
            assetHost,
          });
        return settled;
      } finally {
        if (options.stateStore) await releaseImportBaseline(options.stateStore, baseline);
      }
    });
    await deps.afterImport(caseId, { kind, added });
    return { storedName, ...counts, disclosure };
  }

  /** A new evidence copy from the handle: its sequence, stored copy, custody record and index line. */
  async function storeCopy(
    caseId: string,
    handle: FileHandle,
    originalName: string,
    onEvidenceStored?: OnDiskEvidenceStored,
  ): Promise<StoredCopy> {
    const seq = await store.nextImportSeq(caseId);
    const safe = originalName.replace(/[^\w.\-]+/g, "_").slice(0, 80) || "import.dat";
    const storedName = `${String(seq).padStart(4, "0")}_${safe}`;
    const importedAt = new Date().toISOString();
    const saved = await store.saveImportFromHandle(caseId, storedName, handle);
    await store.appendImport(caseId, {
      caseId,
      sequenceNumber: seq,
      importedAt,
      filename: storedName,
      originalName,
      rows: 0,
      bytes: saved.bytes,
    });
    await onEvidenceStored?.({ storedName, seq, importedAt, sha256: saved.sha256 });
    return { storedName, seq, importedAt, path: saved.path, bytes: saved.bytes };
  }

  /** The copy an interrupted drop attempt stored, which the caller verified holds these bytes (#3894). */
  async function reusedCopy(caseId: string, handle: FileHandle, reuse: ReusedEvidence): Promise<StoredCopy> {
    const { size } = await handle.stat();
    return { ...reuse, path: join(store.importsDir(caseId), reuse.storedName), bytes: size };
  }

  // #1920: reserve the case against an archive before the first evidence write, as ingestStreamed does.
  return (caseId, ...rest) =>
    withIngestAdmission(store.casesRoot, caseId, () => admitted(caseId, ...rest), statusOf);
}
