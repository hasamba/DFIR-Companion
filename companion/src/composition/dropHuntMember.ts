/**
 * One member of a hunt-export zip, imported the way a dropped file is (#2714): read, detected and
 * handed to the same ingest the sweep uses, with the host its client folder names. A member over
 * DFIR_DROP_MAX_BYTES is staged on disk and handed to the drop streamer instead of being read whole.
 * A failure is returned, never thrown, with the member extracted to `_failed/` where it can be.
 */
import { basename, join, posix } from "node:path";
import { decodeImportedText } from "../ingest/decodeText.js";
import { assetHostFromDropRelpath } from "../analysis/assetHost.js";
import { dropWholeReadLimitNote } from "../analysis/dropScan.js";
import { unknownImportHintFor } from "../analysis/importKindHints.js";
import type { ImportDebugRecorder } from "../analysis/importDebug.js";
import { emitImportDebug, logSiemFallback } from "../routes/importDebugEmit.js";
import { siemFallbackWarning } from "../routes/importNotes.js";
import { readZipMember, writeZipMember, type ZipFile, type ZipMember } from "../storage/zipMembers.js";
import {
  createStagingFile,
  extractFailedMember,
  HUNT_ZIP_STAGING,
  moveStagedToFailed,
} from "./dropHuntExtract.js";
import {
  assertDiskRoom,
  DiskBudgetError,
  diskRoomReason,
  isDiskFullError,
  type FreeSpaceProbe,
} from "./dropDiskBudget.js";
import type { MemberOutcome } from "./dropHuntZipLedger.js";
import type { StreamDropFile } from "./dropStreamed.js";
import { ingestDropText, type DropIngestStreamed, type DropResumeDeps } from "./dropRetryCopy.js";
import type { DropRetry } from "./dropRetryCopy.js";
import type { ModelCallHooks } from "./importIngest.js";
import { rm } from "node:fs/promises";

export interface HuntMemberDeps {
  dropMaxBytes: number;
  resolveImportKind: (filename: string, text: string, debug?: ImportDebugRecorder) => string;
  ingestStreamed: DropIngestStreamed; // a member resumed after a restart reuses its stored copy (#3901)
  store: DropResumeDeps["store"];
  stateStore?: DropResumeDeps["stateStore"];
  streamDropFile: StreamDropFile;
  recordImportFailure: (
    caseId: string,
    kind: string,
    filename: string,
    err: unknown,
    debug?: ImportDebugRecorder,
  ) => void;
  /** Free space where a staged member is written (#3673); absent → statfs. Tests inject one. */
  freeSpace?: FreeSpaceProbe;
}

/**
 * A member that could not be staged for lack of disk space (#3673): neither imported nor failed, and
 * never written to the ledger — the zip stays in drop/ and this member is tried again next sweep.
 */
export interface DeferredMember {
  deferred: string;
}

export type HuntMemberResult = MemberOutcome | DeferredMember;

const DISK_ACTION = "extract this result file from the zip";
const DISK_NEXT = "the zip stays in the drop folder and carries on once space is freed";

export interface HuntMemberArgs {
  caseId: string;
  dropDir: string;
  zipRelpath: string;
  zip: ZipFile;
  member: ZipMember;
  modelCall?: ModelCallHooks;
  debug: ImportDebugRecorder;
  /** The copy an unfinished import of this member stored, from the zip's ledger (#3901). */
  retry?: DropRetry;
}

const msg = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/** Where the member would sit had the zip been unzipped in place — the host rules read this path. */
function inPlaceRelpath(zipRelpath: string, member: string): string {
  const dir = posix.dirname(zipRelpath);
  return dir === "." ? member : `${dir}/${member}`;
}

export async function importHuntMember(deps: HuntMemberDeps, a: HuntMemberArgs): Promise<HuntMemberResult> {
  if (a.member.entry.uncompressedSize > deps.dropMaxBytes) return importStaged(deps, a);
  let bytes: Buffer;
  try {
    bytes = await readZipMember(a.zip, a.member.entry, deps.dropMaxBytes);
  } catch (e) {
    return { ok: false, reason: `could not be read from the zip (${msg(e)}) — not extracted` };
  }
  const fail = async (reason: string): Promise<MemberOutcome> => {
    const where = await extractFailedMember(a.dropDir, a.zipRelpath, a.member.name, (out) =>
      out.writeFile(bytes),
    ).then(
      (rel) => ` — extracted to ${rel}`,
      (e) => ` — could not be extracted (${msg(e)})`,
    );
    return { ok: false, reason: reason + where };
  };
  const name = basename(a.member.name);
  try {
    const text = decodeImportedText(bytes);
    if (!text.trim()) return await fail("empty file");
    const kind = deps.resolveImportKind(name, text, a.debug);
    if (kind === "unknown") {
      emitImportDebug(a.caseId, a.debug, "failed");
      return await fail(
        unknownImportHintFor(name, text) ?? "unrecognized file type (not a supported import format)",
      );
    }
    const host = assetHostFromDropRelpath(inPlaceRelpath(a.zipRelpath, a.member.name));
    const { result: r } = await ingestDropText(deps, {
      ...{ caseId: a.caseId, kind, text, name, assetHost: host || undefined },
      ...{ modelCall: a.modelCall, debug: a.debug, retry: a.retry }, // #3901
    });
    if (!r.analyzed)
      return await fail("AI is off — saved as evidence but not analyzed; enable AI and re-import");
    logSiemFallback(a.caseId, a.member.name, kind, a.debug); // a guessed SIEM kind still imports (#1824)
    return { ok: true, ...(r.counts ? { counts: r.counts } : {}), ...siemFallbackWarning(kind, a.debug) };
  } catch (err) {
    deps.recordImportFailure(a.caseId, "drop", name, err, a.debug);
    return fail(msg(err));
  }
}

/** A member over the in-memory cap: staged on disk, streamed if its format streams, else failed. */
async function importStaged(deps: HuntMemberDeps, a: HuntMemberArgs): Promise<HuntMemberResult> {
  try {
    // The declared size is a sound bound: the zip reader errors on a member that inflates past it.
    await assertDiskRoom(join(a.dropDir, HUNT_ZIP_STAGING), a.member.entry.uncompressedSize, deps.freeSpace);
  } catch (e) {
    if (e instanceof DiskBudgetError)
      return { deferred: diskRoomReason(e.freeBytes, DISK_ACTION, DISK_NEXT) };
    throw e;
  }
  const staged = await createStagingFile(a.dropDir);
  try {
    await writeZipMember(a.zip, a.member.entry, staged.handle);
  } catch (e) {
    await staged.handle.close().catch(() => undefined);
    await rm(staged.path, { force: true });
    if (isDiskFullError(e)) return { deferred: diskRoomReason(undefined, DISK_ACTION, DISK_NEXT) };
    return { ok: false, reason: `could not be read from the zip (${msg(e)}) — not extracted` };
  }
  await staged.handle.close();
  const relpath = inPlaceRelpath(a.zipRelpath, a.member.name);
  let reason: string;
  try {
    const r = await deps.streamDropFile(a.caseId, staged.path, relpath, a.debug, false, a.retry); // #3901
    if (r?.deferred) {
      await rm(staged.path, { force: true });
      return { deferred: r.deferred }; // memory held by other imports: the zip resumes next sweep (#3687)
    }
    if (r?.ok) {
      await rm(staged.path, { force: true });
      const counts = r.counts ? { counts: r.counts } : {}; // #2982
      return { ok: true, ...counts, ...(r.warning ? { warning: r.warning } : {}) }; // coverage disclosures travel on
    }
    const mb = Math.round(deps.dropMaxBytes / 1048576);
    reason =
      r?.reason ??
      `larger than the drop folder's ${mb} MB in-memory cap${dropWholeReadLimitNote(deps.dropMaxBytes)} and not a format that streams from disk`;
  } catch (err) {
    deps.recordImportFailure(a.caseId, "drop", basename(a.member.name), err, a.debug);
    reason = msg(err);
  }
  const where = await moveStagedToFailed(a.dropDir, a.zipRelpath, a.member.name, staged.path).then(
    (rel) => ` — extracted to ${rel}`,
    async (e) => {
      await rm(staged.path, { force: true });
      return ` — could not be extracted (${msg(e)})`;
    },
  );
  return { ok: false, reason: reason + where };
}
