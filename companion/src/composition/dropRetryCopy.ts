/**
 * A drop import retried after a restart reuses the copy its interrupted attempt stored (#3884).
 *
 * THE MOVE IS THE DEDUP (composition/dropFolder.ts): a file leaves drop/ only once its import
 * returned, so a server that stops mid-import imports the file again on the next sweep. That retry
 * used to be an ordinary new import — a second `NNNN_<name>` copy of the same bytes in imports/, a
 * second custody "collected" record — and its activity entry said "+0 event(s)", because the rows
 * the interrupted attempt had already merged folded into it.
 *
 * The crash-loop guard's marker (composition/dropInFlight.ts) now remembers the copy each started
 * import stored. When the sweep reaches the same version of the file again, the retry re-imports
 * from that copy — same stored name, same sequence, so the rows fold under one source file and no
 * new copy, custody record or imports-index line is written — but only when the bytes to import
 * hash to the recorded SHA-256 and the stored copy still verifies against it. Anything else (a
 * changed file, a missing or altered copy, an unreadable marker) falls back to a new copy: a
 * different file is new evidence, and nothing is ever skipped. Nothing under imports/ is deleted or
 * rewritten; the earlier copy is the one kept.
 *
 * Covers the text read whole (the one-file path most drop imports take), a file streamed from disk
 * (composition/dropStreamed.ts — hashed by streaming, never read whole, #3894) and a member of a
 * small-file batch (its copy is recorded as the batch stores it; a member with an unreturned start
 * retries one by one — a text member through the text path above, #3894, a gzip CloudTrail member
 * through the streamed path, #3895). Also a macOS `.btm` (its bytes, ingestDropBinary), a hunt-export
 * zip's member and an offline collection's result file (the copy is kept per member in the zip's
 * ledger, composition/dropHuntZipLedger.ts) and an auto-run tool's output (hashed after the tool
 * runs: a tool whose output differs stores a new copy, which is different evidence) — #3901.
 */
import { createHash } from "node:crypto";
import { join } from "node:path";
import type { StateStore } from "../analysis/stateStore.js";
import { searchLikePattern } from "../analysis/searchFoldPrefilter.js";
import type { ImportDebugRecorder } from "../analysis/importDebug.js";
import { logLine } from "../logging/serverLogger.js";
import type { CaseStore } from "../storage/caseStore.js";
import type { FileHandle } from "node:fs/promises";
import { hashHandle } from "../analysis/custody.js";
import { openNoFollow } from "../storage/noFollowRead.js";
import type {
  ImportHostInput,
  ModelCallHooks,
  OnEvidenceStored,
  ReusedEvidence,
  StreamedIngestResult,
} from "../routes/context.js";

/** The copy a started drop import stored in imports/, as the in-flight marker keeps it. */
export interface DropStoredCopy {
  name: string;
  seq: number;
  importedAt: string;
  sha256: string;
}

/** What the sweep hands one file's import about earlier attempts of it (composition/dropBatch.ts). */
export interface DropRetry {
  /** The copy an unreturned attempt of this version of the file stored. */
  prior?: DropStoredCopy;
  /** Remember the copy this attempt stored. Best effort. */
  record(copy: DropStoredCopy): Promise<void>;
}

/** A retry that reused the interrupted attempt's copy, for the activity entry. */
export interface DropResumed {
  storedName: string;
  /** Forensic events from that copy already in the case before the retry ran. */
  priorEvents: number;
}

const STORED_NAME = /^(\d{4,})_[\w.\-]+$/;
const SHA256 = /^[0-9a-f]{64}$/;

/** A marker value that names a stored copy safely: a bare `NNNN_<name>` whose number is its seq. */
export function isDropStoredCopy(v: unknown): v is DropStoredCopy {
  if (!v || typeof v !== "object") return false;
  const c = v as Partial<DropStoredCopy>;
  const m = typeof c.name === "string" ? STORED_NAME.exec(c.name) : null;
  return (
    !!m &&
    Number.isInteger(c.seq) &&
    (c.seq as number) > 0 &&
    Number(m[1]) === c.seq &&
    typeof c.importedAt === "string" &&
    typeof c.sha256 === "string" &&
    SHA256.test(c.sha256)
  );
}

/** The SHA-256 of the bytes a text import stores (saveImport writes the text as UTF-8). */
export function sha256OfText(text: string): string {
  return sha256OfBytes(Buffer.from(text, "utf8"));
}

/** The SHA-256 of the bytes a binary import stores verbatim (#3901). */
export function sha256OfBytes(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** The prior copy when the bytes to import are the ones it holds and it still verifies; else undefined. */
export async function reusableCopy(
  store: Pick<CaseStore, "importsDir">,
  caseId: string,
  prior: DropStoredCopy | undefined,
  sha256: string,
): Promise<DropStoredCopy | undefined> {
  if (!prior || prior.sha256 !== sha256) return undefined;
  try {
    const copy = await openNoFollow(join(store.importsDir(caseId), prior.name));
    try {
      return (await hashHandle(copy)) === sha256 ? prior : undefined; // streamed: never held whole
    } finally {
      await copy.close().catch(() => undefined);
    }
  } catch {
    return undefined; // gone or unreadable: a new copy, never a skipped import
  }
}

/**
 * reusableCopy for a file streamed from disk (#3894): both sides are hashed by streaming, never read
 * whole, and only when the recorded copy is the same size as the file — a multi-GB copy is not
 * hashed just to learn it differs. The handle is left open, its position untouched.
 */
export async function reusableCopyStreamed(
  store: Pick<CaseStore, "importsDir">,
  caseId: string,
  prior: DropStoredCopy | undefined,
  handle: FileHandle,
): Promise<DropStoredCopy | undefined> {
  if (!prior) return undefined;
  try {
    const copy = await openNoFollow(join(store.importsDir(caseId), prior.name));
    try {
      if ((await copy.stat()).size !== (await handle.stat()).size) return undefined;
      if ((await hashHandle(handle)) !== prior.sha256) return undefined;
      return (await hashHandle(copy)) === prior.sha256 ? prior : undefined;
    } finally {
      await copy.close().catch(() => undefined);
    }
  } catch {
    return undefined; // gone or unreadable: a new copy, never a skipped import
  }
}

/** The server-log line of a retry that reuses its interrupted attempt's copy. */
export function logDropResumed(
  caseId: string,
  name: string,
  copy: DropStoredCopy,
  priorEvents?: number, // unknown without a state store: not named
): void {
  const already = priorEvents === undefined ? "" : ` (${priorEvents} event(s) already in the case)`;
  logLine(`[drop] ${caseId}: ${name} resumed after a restart — reusing stored copy ${copy.name}${already}`);
}

const COUNT_PAGE = 2000;

/** Forensic events whose source is `storedName`. Best effort: a failed read counts what it saw. */
export async function forensicEventsFrom(
  stateStore: Pick<StateStore, "queryForensicTimeline"> | undefined,
  caseId: string,
  storedName: string,
): Promise<number> {
  if (!stateStore) return 0;
  const like = { searchPrefilter: true, searchLike: searchLikePattern(storedName), includeTotal: false };
  let n = 0;
  let cursor: number | null = null;
  try {
    do {
      const at = cursor ?? undefined;
      const page = await stateStore.queryForensicTimeline(caseId, { ...like, cursor: at, limit: COUNT_PAGE });
      n += page.entities.filter((e) => e.sourceScreenshots.includes(storedName)).length;
      cursor = page.nextCursor;
    } while (cursor !== null);
  } catch (err) {
    logLine(`[drop] ${caseId}: could not count ${storedName}'s events — ${(err as Error).message}`);
  }
  return n;
}

/** The drop folder's ingestStreamed: the route context's, plus the stored copy to reuse (#3884). */
export type DropIngestStreamed = (
  caseId: string,
  kind: string,
  text: string,
  originalName: string,
  minSeverity?: undefined,
  provenance?: undefined,
  assetHost?: ImportHostInput, // declared (asset=<HOST>/, #1496) or a KAPE folder candidate (#3610)
  modelCall?: ModelCallHooks, // names the sweep job's model when a CSV/log runs one (#1629)
  debug?: ImportDebugRecorder, // this attempt's import-debug recorder (#1736)
  undoLabel?: undefined,
  onEvidenceStored?: OnEvidenceStored, // records the stored copy on the in-flight marker
  reuse?: ReusedEvidence,
  doorway?: "drop",
) => Promise<StreamedIngestResult>;

export interface DropTextIngest {
  store: Pick<CaseStore, "importsDir">;
  stateStore?: Pick<StateStore, "queryForensicTimeline">;
  ingestStreamed: DropIngestStreamed;
}

export interface DropTextFile {
  caseId: string;
  kind: string;
  text: string;
  name: string;
  assetHost?: ImportHostInput;
  modelCall?: ModelCallHooks;
  debug?: ImportDebugRecorder;
  retry?: DropRetry;
}

/** What one import takes from an interrupted attempt (#3901): the copy to reuse, and how to record its own. */
export interface DropResume {
  reuse?: ReusedEvidence;
  record?: OnEvidenceStored;
  resumed?: DropResumed;
}

export interface DropResumeDeps {
  store: Pick<CaseStore, "importsDir">;
  stateStore?: Pick<StateStore, "queryForensicTimeline">;
}

/**
 * The reuse decision every in-memory drop import shares: the prior copy when the bytes to import
 * (`sha256`, called only on a retry) are the ones it holds and it still verifies, else a new copy —
 * recorded through `retry.record` once stored. No retry: nothing to reuse or record.
 */
export async function resumeDropCopy(
  deps: DropResumeDeps,
  caseId: string,
  name: string,
  retry: DropRetry | undefined,
  sha256: () => string,
): Promise<DropResume> {
  if (!retry) return {};
  const sha = sha256();
  const record: OnEvidenceStored = ({ storedName, importedAt, seq }) =>
    retry.record({ name: storedName, seq, importedAt, sha256: sha });
  const copy = await reusableCopy(deps.store, caseId, retry.prior, sha);
  if (!copy) return { record };
  const priorEvents = deps.stateStore
    ? await forensicEventsFrom(deps.stateStore, caseId, copy.name)
    : undefined;
  logDropResumed(caseId, name, copy, priorEvents);
  return {
    record,
    reuse: { storedName: copy.name, importedAt: copy.importedAt, seq: copy.seq },
    resumed: { storedName: copy.name, priorEvents: priorEvents ?? 0 },
  };
}

/** One dropped text file's ingest: reuses the interrupted attempt's copy when it may, else stores one. */
export async function ingestDropText(
  deps: DropTextIngest,
  f: DropTextFile,
): Promise<{ result: StreamedIngestResult; resumed?: DropResumed }> {
  const { reuse, record, resumed } = await resumeDropCopy(deps, f.caseId, f.name, f.retry, () =>
    sha256OfText(f.text),
  );
  const result = await deps.ingestStreamed(
    f.caseId,
    f.kind,
    f.text,
    f.name,
    undefined,
    undefined,
    f.assetHost,
    f.modelCall,
    f.debug,
    undefined,
    record,
    reuse,
    "drop",
  );
  return resumed ? { result, resumed } : { result };
}

/** The byte-native ingest of a macOS `.btm` (#1013), plus the stored copy to reuse (#3901). */
export type DropIngestBinary = (
  caseId: string,
  bytes: Buffer,
  originalName: string,
  debug?: ImportDebugRecorder,
  onEvidenceStored?: OnEvidenceStored, // records the stored copy on the in-flight marker
  reuse?: ReusedEvidence,
) => Promise<StreamedIngestResult>;

/** One dropped `.btm`: the binary twin of ingestDropText (#3901). */
export async function ingestDropBinary(
  deps: DropResumeDeps & { ingestBinary: DropIngestBinary },
  f: { caseId: string; bytes: Buffer; name: string; debug?: ImportDebugRecorder; retry?: DropRetry },
): Promise<{ result: StreamedIngestResult; resumed?: DropResumed }> {
  const { reuse, record, resumed } = await resumeDropCopy(deps, f.caseId, f.name, f.retry, () =>
    sha256OfBytes(f.bytes),
  );
  const result = await deps.ingestBinary(f.caseId, f.bytes, f.name, f.debug, record, reuse);
  return resumed ? { result, resumed } : { result };
}
