import { readFile, mkdir, open, type FileHandle } from "node:fs/promises";
import { createHash } from "node:crypto";
import { join, relative, isAbsolute, sep } from "node:path";
import type { CaseStore } from "../storage/caseStore.js";
import { StateLock } from "./stateLock.js";
import { authenticatedActorFields } from "../auth/identityContext.js";
import { openServerPath, type ServerPathPolicy } from "../storage/serverPathGuard.js";
import { atomicWrite } from "../storage/atomicWrite.js";

// Evidence here is disk images, memory dumps and Plaso super-timelines — routinely 400 MB+, and
// past V8's ~512 MB string ceiling. readFile() would OOM on exactly the artifacts custody matters
// most for, so hash in 1 MB chunks and never hold the file in memory.
export async function hashFile(path: string): Promise<string> {
  const handle = await open(path, "r");
  try {
    return await hashHandle(handle);
  } finally {
    await handle.close();
  }
}

/** hashFile on a handle already open — the one a path guard judged (#1834). Leaves it open. */
export async function hashHandle(handle: FileHandle): Promise<string> {
  return (await hashHandleBoth(handle)).sha256;
}

/** SHA-256 and SHA-1 of an open handle in ONE read pass (#2111). SHA-1 is for cross-tool lookup only. */
export async function hashHandleBoth(handle: FileHandle): Promise<{ sha256: string; sha1: string }> {
  const sha256 = createHash("sha256");
  const sha1 = createHash("sha1");
  for await (const chunk of handle.createReadStream({ start: 0, autoClose: false, highWaterMark: 1 << 20 })) {
    sha256.update(chunk as Buffer);
    sha1.update(chunk as Buffer);
  }
  return { sha256: sha256.digest("hex"), sha1: sha1.digest("hex") };
}

/**
 * The server-path policy a custody record is made under, and re-checked under (#1792, #1841): the
 * Companion's config and other cases' storage are refused; this case's own files are allowed. Every
 * producer of records writes paths it allows — POST /custody is guarded by it, and the companion's
 * own artifacts live in the case dir (archive-aware, so an archived case still verifies).
 */
export function custodyPathPolicy(
  cases: { casesRoot: string; caseDir(caseId: string): string },
  caseId: string,
): ServerPathPolicy {
  return {
    casesRoot: cases.casesRoot,
    allowUnder: [cases.caseDir(caseId)],
    allowedLabel: "this case's own files",
  };
}

/**
 * What re-hashing a recorded path found. `refused` carries the guard's reason; `unreadable` the
 * open/read error code (EACCES, EIO, …) — distinct from missing (#3241). No hash is taken for either.
 */
type Rehash =
  { sha256: string; sha1?: string } | { refused: string } | { missing: true } | { unreadable: string };

/** An artifact recordExport could not attest to, and so recorded no `exported` entry for (#3180). */
export interface CustodyExportSkip {
  artifactPath: string;
  reason: "missing" | "refused" | "unreadable";
  /** The guard's reason for `refused`; the error code (or message) for `unreadable`. */
  detail?: string;
}

function exportSkip(
  artifactPath: string,
  found: { refused: string } | { missing: true } | { unreadable: string },
): CustodyExportSkip {
  if ("missing" in found) return { artifactPath, reason: "missing" };
  if ("refused" in found) return { artifactPath, reason: "refused", detail: found.refused };
  return { artifactPath, reason: "unreadable", detail: found.unreadable };
}

const CHANGED_WHILE_CHECKED =
  "refused: the file changed while it was being checked (replaced by a link) — nothing was read";

/**
 * Re-hash a RECORDED path the way it was recorded: open once through the server-path guard, judge the
 * open handle, hash that handle. By name, a path swapped since the record for a link to a protected
 * file would hand out that file's hash, and a FIFO would block open() forever (#1841).
 */
async function rehashRecorded(policy: ServerPathPolicy, artifactPath: string): Promise<Rehash> {
  try {
    const opened = await openServerPath(artifactPath, policy);
    if (opened.refusal) return { refused: opened.refusal.error };
    try {
      return await hashHandleBoth(opened.file.handle);
    } finally {
      await opened.file.handle.close();
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") return { missing: true };
    // O_NOFOLLOW met a link swapped in after the guard resolved the path.
    if (code === "ELOOP") return { refused: CHANGED_WHILE_CHECKED };
    // Any other open/read error (a changed ACL, a locked file, a failing disk): one artifact's answer,
    // never a throw that takes the whole verification down with it (#3241).
    return { unreadable: code ?? (err as Error).message };
  }
}

/**
 * What happened to the artifact. A custody chain is a sequence of events, not a one-off inventory
 * line — "collected" alone cannot answer who has since held or released the evidence.
 *
 * `received` (#2111) means the bytes ARRIVED at the companion, before any parser ran. Its path is a
 * virtual `received:` marker, not a file, so integrity re-hashing skips it.
 */
export const CUSTODY_EVENTS = ["collected", "accessed", "transferred", "exported", "received"] as const;

/**
 * `credential-deleted` (#2347): the companion erased a cloud credential this case used. Written only
 * by the server — never accepted from POST /cases/:id/custody, which checks CUSTODY_EVENTS — and,
 * like `received`, its path is a virtual `cloud-credential:` marker that integrity re-hashing skips.
 */
export const CREDENTIAL_DELETED_EVENT = "credential-deleted";
/**
 * `credential-detached` (#2347): a credential this case used was detached from it when the case
 * ended, because another case still uses it. Same provenance, same rules as `credential-deleted`:
 * server-written only, and a virtual path that integrity re-hashing skips.
 */
export const CREDENTIAL_DETACHED_EVENT = "credential-detached";
export type CredentialCustodyEvent = typeof CREDENTIAL_DELETED_EVENT | typeof CREDENTIAL_DETACHED_EVENT;
/**
 * `trusted-source-marked` (#2561): the analyst set, changed or cleared an `ours`/`responder` mark on a
 * source (an IP, an AWS access key id or principal ARN) whose routine rows are then tagged
 * `trusted-activity`. Server-written only, like the credential events, on a virtual `trusted-source:`
 * path that integrity re-hashing skips; the hash pins the entry's own description of the mark.
 */
export const TRUSTED_SOURCE_EVENT = "trusted-source-marked";
export type CustodyEvent =
  (typeof CUSTODY_EVENTS)[number] | CredentialCustodyEvent | typeof TRUSTED_SOURCE_EVENT;

/** True for the events a client may record (POST /cases/:id/custody). */
export function isCustodyEvent(value: unknown): value is CustodyEvent {
  return typeof value === "string" && (CUSTODY_EVENTS as readonly string[]).includes(value);
}

/** True for every event the SERVER may write: the client ones plus the credential events (#2347). */
function isRecordableCustodyEvent(value: unknown): value is CustodyEvent {
  return (
    isCustodyEvent(value) ||
    value === CREDENTIAL_DELETED_EVENT ||
    value === CREDENTIAL_DETACHED_EVENT ||
    value === TRUSTED_SOURCE_EVENT
  );
}

/** True for an entry with no file behind it: a receipt (#2111), a deleted/detached credential (#2347), a trusted-source mark (#2561). */
export function isVirtualCustodyEvent(event: CustodyEvent | undefined): boolean {
  return (
    event === "received" ||
    event === CREDENTIAL_DELETED_EVENT ||
    event === CREDENTIAL_DETACHED_EVENT ||
    event === TRUSTED_SOURCE_EVENT
  );
}

export interface CustodyRecord {
  /** Always absolute, in both directions — see StoredCustodyRecord for how it is persisted. */
  artifactPath: string;
  sha256: string;
  /** SHA-1 of the same bytes, for lookup in tools that still key on it (#2111). Absent on older records. */
  sha1?: string;
  /** Size of the bytes, set on `received` entries. */
  bytes?: number;
  collectedBy: string;
  actorId?: string;
  actorDisplayName?: string;
  actorKind?: "local" | "oidc" | "service";
  collectedAt: string;
  source: string;
  trigger: string;
  caseId: string;
  event: CustodyEvent;
  /**
   * On a `credential-deleted` or `credential-detached` entry only (#2347): which credential, never
   * its secret. `identifier` is the AWS account, Microsoft tenant or GCP project; `collections` the
   * case's collections that used it.
   */
  credential?: {
    accountId: string;
    provider: string;
    name: string;
    identifier: string;
    addedBy: string;
    addedAt: string;
    collections: string[];
    reason: string;
    /** On `credential-detached` only (#2378): the release that recorded it, so a retry skips it. */
    releaseToken?: string;
  };
  /**
   * On a `trusted-source-marked` entry only (#2561): the source value, its label before and after
   * (null = unset), and how many forensic rows carried a `trusted-activity` tag after the recompute.
   */
  trustedSource?: {
    value: string;
    before: string | null;
    after: string | null;
    rowsTagged: number;
  };
  /** Position in this case's custody chain. Strictly increasing; gaps are legal (see nextCustodySeq). */
  seq: number;
  /** SHA-256 of the preceding stored line; "" for the first record in the log. */
  prevHash: string;
}

/**
 * What a caller hands to record(). `seq` and `prevHash` are the chain's business and are assigned
 * here, never accepted from outside — a caller that could pick its own would be able to forge a
 * link. `event` defaults to "collected".
 */
export type CustodyRecordInput = Omit<CustodyRecord, "seq" | "prevHash" | "event"> & { event?: CustodyEvent };

/**
 * How a record is written to custody.jsonl. An absolute path is only valid for as long as the case
 * folder stays put, and it does not: archiving moves it to <root>/_archived/<caseId>, and the whole
 * cases root moves on a DFIR_CASES_ROOT change, a container remount or a restore from backup. Every
 * artifact recorded before such a move would then verify as "missing" — the integrity check would
 * cry tampering over evidence sitting intact one directory across.
 *
 * So an artifact that lives inside the case dir is stored relative to it and re-resolved through the
 * (archive-aware) caseDir() on every read. Evidence collected from outside the case dir — mounted
 * images, external tool output, the POST /cases/:id/custody case — has nothing to be relative TO, so
 * it keeps its absolute path and omits the marker. Records written before this distinction existed
 * also lack the marker, which is exactly right: they are absolute.
 *
 * This stays internal. Callers hand in and get back absolute paths, unchanged.
 */
interface StoredCustodyRecord extends CustodyRecord {
  relativeTo?: "case-dir";
}

export interface CustodyMismatch {
  artifactPath: string;
  recordedSha256: string;
  actualSha256: string | null;
  recordedSha1?: string;
  actualSha1?: string;
  /**
   * `refused`: the recorded path now names something the server-path guard will not read (#1841).
   * `unreadable`: opening or reading it failed — permissions, a lock, an I/O error (#3241).
   */
  reason: "hash-mismatch" | "missing" | "refused" | "unreadable";
  /** Why a `refused` or `unreadable` artifact was not read (the guard's reason, or the error code). */
  detail?: string;
}

/** A place where the log stopped being a chain: an entry was altered, removed, or replayed. */
export interface CustodyChainBreak {
  /** 1-indexed position in custody.jsonl, so the break is findable even if seq itself was forged. */
  line: number;
  seq: number | null;
  /**
   * `head-regression` (#2150): the log no longer reaches the head pinned at the last append — lines
   * were cut off the end, or the pinned head line and everything after it was rewritten. `line` and
   * `seq` name the pinned head that is gone; `line: 0` means the pin itself is unreadable.
   */
  reason: "prev-hash-mismatch" | "seq-out-of-order" | "unparseable" | "head-regression";
}

/** Where the custody chain currently ends. Signed into the manifest to pin the log's length. */
export interface CustodyChainHead {
  records: number;
  headSeq: number | null;
  /** Hash of the last stored line; "" when nothing has been recorded. */
  headHash: string;
}

/** File name of the pinned chain head, in the case's metadata dir next to custody.jsonl (#2150). */
export const CUSTODY_HEAD_FILENAME = "custody-head.json";

function isChainHead(value: unknown): value is CustodyChainHead {
  if (!value || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return (
    Number.isInteger(v.records) &&
    (v.records as number) >= 0 &&
    (v.headSeq === null || typeof v.headSeq === "number") &&
    typeof v.headHash === "string"
  );
}

/**
 * Compare the log against the head pinned at the last append (#2150). Only a REGRESSION is a break:
 * a log AHEAD of its pin is what a crash between the append and the pin write leaves, and is benign.
 * A missing pin is a case recorded before pinning existed — it gets one on its next append. A pin
 * that is present but unreadable is reported (line 0), never treated as clean.
 */
function headRegression(pin: unknown, lines: readonly string[]): CustodyChainBreak | null {
  if (pin === undefined) return null;
  if (!isChainHead(pin)) return { line: 0, seq: null, reason: "head-regression" };
  if (pin.records === 0) return null;
  const atHead = lines[pin.records - 1];
  if (atHead !== undefined && hashLine(atHead) === pin.headHash) return null;
  return { line: pin.records, seq: pin.headSeq, reason: "head-regression" };
}

/** Hash of one stored line, exactly as it sits in the file — the unit the chain links together. */
function hashLine(line: string): string {
  return createHash("sha256").update(line, "utf8").digest("hex");
}

/** Records, head and breaks read together under the append lock (#3181). */
export interface CustodySnapshot {
  records: CustodyRecord[];
  head: CustodyChainHead;
  breaks: CustodyChainBreak[];
}

/** Where the stored lines end — see CustodyStore.chainHead. */
function headFromLines(lines: readonly string[]): CustodyChainHead {
  if (lines.length === 0) return { records: 0, headSeq: null, headHash: "" };
  let headSeq: number | null = null;
  try {
    const tail = JSON.parse(lines[lines.length - 1]) as StoredCustodyRecord;
    if (typeof tail.seq === "number") headSeq = tail.seq;
  } catch {
    // a malformed tail still has a hash, which is what the chain actually links
  }
  return { records: lines.length, headSeq, headHash: hashLine(lines[lines.length - 1]) };
}

/** The chain walk of CustodyStore.verifyChain over lines already read, plus the pin check. */
function breaksFromLines(pin: unknown, lines: readonly string[]): CustodyChainBreak[] {
  const breaks: CustodyChainBreak[] = [];
  let lastSeq: number | null = null;

  for (let i = 0; i < lines.length; i++) {
    let stored: StoredCustodyRecord;
    try {
      stored = JSON.parse(lines[i]) as StoredCustodyRecord;
    } catch {
      // NOT load()'s tolerance. load() skips a bad line because a reader wants the records it can
      // still show; this walk exists to answer "was the log altered", and a line that is present
      // and unreadable is exactly that. Skipping it let a corrupted tail report "chain intact".
      // Recorded and then skipped, so one bad line does not blind the walk to breaks after it —
      // lastSeq is left alone so the next record still compares against the last GOOD seq.
      breaks.push({ line: i + 1, seq: null, reason: "unparseable" });
      continue;
    }
    const seq = typeof stored.seq === "number" ? stored.seq : null;

    if (typeof stored.prevHash === "string") {
      const expected = i === 0 ? "" : hashLine(lines[i - 1]);
      if (stored.prevHash !== expected) breaks.push({ line: i + 1, seq, reason: "prev-hash-mismatch" });
    }
    if (seq !== null && lastSeq !== null && seq <= lastSeq) {
      breaks.push({ line: i + 1, seq, reason: "seq-out-of-order" });
    }
    if (seq !== null) lastSeq = seq;
  }
  const regression = headRegression(pin, lines);
  return regression ? [...breaks, regression] : breaks;
}

/** Prefix of the virtual path a `received` entry carries — never a filesystem location (#2111). */
export const RECEIVED_PATH_PREFIX = "received:";
/** Prefix of the virtual path a `credential-deleted` or `credential-detached` entry carries (#2347). */
export const CREDENTIAL_PATH_PREFIX = "cloud-credential:";
/** Prefix of the virtual path a `trusted-source-marked` entry carries (#2561). */
export const TRUSTED_SOURCE_PATH_PREFIX = "trusted-source:";
/**
 * Prefix of the virtual path a `transferred` entry carries for bytes SENT out that the case never
 * stored — a SO-CRATES upload (#3242). Re-hashing skips it: there is no file to read.
 */
export const SENT_PATH_PREFIX = "sent:";
/**
 * A virtual marker rather than a file. POST /cases/:id/custody requires an absolute path, so a client
 * cannot use one of these prefixes to hide a real artifact from verification.
 */
export const isReceivedPath = (artifactPath: string): boolean =>
  artifactPath.startsWith(RECEIVED_PATH_PREFIX) ||
  artifactPath.startsWith(SENT_PATH_PREFIX) ||
  artifactPath.startsWith(CREDENTIAL_PATH_PREFIX) ||
  artifactPath.startsWith(TRUSTED_SOURCE_PATH_PREFIX);

/**
 * artifactPath expressed relative to caseDir, or null when it lives outside. Shared by the store
 * (which persists the relative form) and the manifest (which publishes it), so both answer
 * "is this artifact inside the case?" the same way.
 */
export function toCaseRelative(caseDir: string, artifactPath: string): string | null {
  if (isReceivedPath(artifactPath)) return null;
  const rel = relative(caseDir, artifactPath);
  // "" is the case dir itself; ".." escapes it; an absolute result means a different root entirely.
  if (!rel || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return null;
  return rel;
}

export class CustodyStore {
  // Serializes the read-tail → append critical section per case. Two concurrent imports would
  // otherwise both read the same tail line, compute the same prevHash, and fork the chain into two
  // records claiming the same predecessor — which reads exactly like tampering afterwards.
  private readonly appendLock = new StateLock();

  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return this.cases.custodyLogPath(caseId);
  }

  /** The chain head pinned beside the log on every append, so a cut-off tail shows (#2150). */
  private headPath(caseId: string): string {
    return join(this.cases.metadataDir(caseId), CUSTODY_HEAD_FILENAME);
  }

  /**
   * The pinned head as stored: undefined when there is no pin yet (a legacy case), the parsed JSON
   * otherwise, and null when the file will not parse — headRegression() reports that as a break.
   */
  private async pinnedHead(caseId: string): Promise<unknown> {
    let text: string;
    try {
      text = await readFile(this.headPath(caseId), "utf8");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return undefined;
      throw err;
    }
    try {
      return JSON.parse(text) as unknown;
    } catch {
      return null;
    }
  }

  /** The stored lines of custody.jsonl, verbatim; [] when the log does not exist yet. */
  private async storedLines(caseId: string): Promise<string[]> {
    try {
      return (await readFile(this.path(caseId), "utf8")).split("\n").filter((l) => l.trim().length > 0);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw err;
    }
  }

  /**
   * Whether artifactPath lives inside the case dir, and if so where. Deliberately derived from the
   * path rather than declared by the caller: an artifact the companion stored itself always lands
   * inside the case dir and externally collected evidence generally does not, so the two are already
   * distinguishable — and a manual record that does name an in-case file gets the same
   * relocation-proofing for free.
   */
  private caseRelative(caseId: string, artifactPath: string): string | null {
    return toCaseRelative(this.cases.caseDir(caseId), artifactPath);
  }

  /** rehashRecorded for each distinct path once — a path recorded many times is opened once. */
  private rehasher(caseId: string): (artifactPath: string) => Promise<Rehash> {
    const policy = custodyPathPolicy(this.cases, caseId);
    const seen = new Map<string, Promise<Rehash>>();
    return (artifactPath) => {
      let pending = seen.get(artifactPath);
      if (!pending) {
        pending = rehashRecorded(policy, artifactPath);
        seen.set(artifactPath, pending);
      }
      return pending;
    };
  }

  /**
   * Where the chain currently ends: how many records, the last seq, and the hash of the last stored
   * line. Signed into the manifest so the log's length is pinned outside the case folder; the same
   * shape is also pinned beside the log on every append (#2150), which verifyChain checks at rest.
   */
  async chainHead(caseId: string): Promise<CustodyChainHead> {
    return headFromLines(await this.storedLines(caseId));
  }

  /**
   * Records, chain head and chain breaks from ONE read of the log, taken while no append is running
   * (#3181). The signed manifest pins the head beside the records it lists; three separate reads let
   * an append land between them and sign a head that does not match the records. The pin is read
   * before the log, as in verifyChain. Never call this from inside appendChained — the lock is not
   * re-entrant.
   */
  async snapshot(caseId: string): Promise<CustodySnapshot> {
    return this.appendLock.runExclusive(caseId, async () => {
      const pin = await this.pinnedHead(caseId);
      const lines = await this.storedLines(caseId);
      return {
        records: this.recordsFromLines(caseId, lines),
        head: headFromLines(lines),
        breaks: breaksFromLines(pin, lines),
      };
    });
  }

  async record(caseId: string, input: CustodyRecordInput): Promise<CustodyRecord> {
    return (await this.appendChained(caseId, [input]))[0];
  }

  /** Several records as one run of the chain, in one append (#2378). An empty list writes nothing. */
  async recordMany(caseId: string, inputs: CustodyRecordInput[]): Promise<CustodyRecord[]> {
    return this.appendChained(caseId, inputs);
  }

  /**
   * Append a batch of records as one unbroken run of the chain, under a single lock acquisition.
   * A batch shares the lock rather than looping over record() so that an export of a thousand
   * artifacts costs one read of the log instead of a thousand reads of a log that keeps growing.
   */
  private async appendChained(caseId: string, inputs: CustodyRecordInput[]): Promise<CustodyRecord[]> {
    if (inputs.length === 0) return [];
    const authenticated = authenticatedActorFields();
    return this.appendLock.runExclusive(caseId, async () => {
      // #2584: the line count and last line, not the whole log — reused while the file is exactly as
      // the last read or our own append left it, read in full after any other change.
      const tail = await this.cases.auditLogTail(caseId, this.path(caseId));
      // The chain links STORED lines, not resolved ones: a case-relative path is what is actually on
      // disk, so archiving the case (which rewrites no lines) leaves every link intact. Chaining the
      // resolved absolute form would break the whole chain the moment the folder moved.
      let prevHash = tail.lastLine === null ? "" : hashLine(tail.lastLine);
      const records: CustodyRecord[] = [];
      const pending: string[] = [];

      for (const input of inputs) {
        const record: CustodyRecord = {
          ...input,
          ...(authenticated ? { ...authenticated, collectedBy: authenticated.actorDisplayName } : {}),
          event: isRecordableCustodyEvent(input.event) ? input.event : "collected",
          seq: await this.cases.nextCustodySeq(caseId),
          prevHash,
        };
        const rel = this.caseRelative(caseId, record.artifactPath);
        const stored: StoredCustodyRecord =
          rel === null ? record : { ...record, artifactPath: rel, relativeTo: "case-dir" };
        const line = JSON.stringify(stored);
        // Each line in the batch links to the one before it, exactly as separate appends would.
        prevHash = hashLine(line);
        pending.push(line);
        records.push(record);
      }

      // A log that has already regressed past its pin keeps that pin (#2150). Re-pinning from the
      // truncated log would make the next routine import erase the evidence of missing records. The
      // new records are still appended — custody append never fails an import — and because the log
      // is append-only, the old pin keeps mismatching (line missing, or a different line in its
      // place), so verifyChain reports the regression on every later append too. No pin, a pin of
      // 0, or a log ahead of its pin (a crash between the two writes) is not a regression.
      const regressed = await this.regressedFromPin(caseId, tail);

      await this.cases.withCaseWrite(this.path(caseId), async () => {
        await mkdir(this.cases.metadataDir(caseId), { recursive: true }); // refused for a deleted case (#1855)
        await this.cases.appendAuditLines(this.path(caseId), pending.join("\n") + "\n");
        if (regressed) return;
        // Log FIRST, pin second: a crash between them leaves the log ahead of its pin, which
        // verifyChain treats as benign. The reverse order would read as a truncation (#2150).
        const head: CustodyChainHead = {
          records: tail.lineCount + pending.length,
          headSeq: records[records.length - 1].seq,
          headHash: prevHash,
        };
        await atomicWrite(this.headPath(caseId), JSON.stringify(head));
      });
      // Callers get back the absolute form — the relative one never leaves this class.
      return records;
    });
  }

  /**
   * headRegression() against the pinned head, without reading the whole log in the usual case
   * (#2584): a pin written by the last append names exactly the log's last line, so the tail
   * answers it. Any other pin (a log ahead of it after a crash, or a regression) is checked against
   * the full log, exactly as before.
   */
  private async regressedFromPin(
    caseId: string,
    tail: { lineCount: number; lastLine: string | null },
  ): Promise<boolean> {
    const pin = await this.pinnedHead(caseId);
    if (isChainHead(pin) && pin.records > 0 && pin.records === tail.lineCount && tail.lastLine !== null) {
      return hashLine(tail.lastLine) !== pin.headHash;
    }
    if (pin === undefined || (isChainHead(pin) && pin.records === 0)) return false;
    return headRegression(pin, await this.storedLines(caseId)) !== null;
  }

  /**
   * Record that every artifact under custody left the instance — one `exported` event per artifact,
   * because a per-artifact chain that omits "this left the building" is not a custody chain.
   *
   * Each artifact is re-hashed rather than reusing the hash on file: the export must state the bytes
   * it actually carried out. An artifact that is missing, refused by the server-path guard, or
   * unreadable gets no entry — nothing about it is attested — and is handed to `onSkipped` once per
   * path, so the caller can log it (#3180). A skip never fails the export. Call this AFTER the export
   * succeeds, so a failed export never logs one that happened.
   */
  async recordExport(
    caseId: string,
    opts: { exportedBy: string; destination: string; onSkipped?: (skip: CustodyExportSkip) => void },
  ): Promise<CustodyRecord[]> {
    const existing = await this.load(caseId);
    // A receipt names bytes that were never stored; there is nothing to re-hash or to have left.
    const artifactPaths = [
      ...new Set(
        existing
          .filter((r) => !isVirtualCustodyEvent(r.event) && !isReceivedPath(r.artifactPath)) // nor bytes sent out (#3242)
          .map((r) => r.artifactPath),
      ),
    ];
    const exportedAt = new Date().toISOString();
    const inputs: CustodyRecordInput[] = [];
    const rehash = this.rehasher(caseId);

    for (const artifactPath of artifactPaths) {
      // Missing, refused by the server-path guard (#1841), or unreadable (an open/read error such
      // as EACCES or EIO — distinct from missing): no entry, but the caller hears about it (#3180).
      const found = await rehash(artifactPath);
      if (!("sha256" in found)) {
        opts.onSkipped?.(exportSkip(artifactPath, found));
        continue;
      }
      inputs.push({
        artifactPath,
        sha256: found.sha256,
        ...(found.sha1 ? { sha1: found.sha1 } : {}),
        caseId,
        event: "exported",
        collectedBy: opts.exportedBy,
        collectedAt: exportedAt,
        source: opts.destination,
        trigger: "export",
      });
    }
    return this.appendChained(caseId, inputs);
  }

  /**
   * Record that named artifacts left this machine for somewhere else — the event for shipping
   * evidence to an analysis host: a remote sandbox, a colleague's workstation, an MCP-fronted
   * SIFT/REMnux box (#296). The companion otherwise keeps evidence on the box it was imported on,
   * so a transfer is the moment that stops being true and the chain has to say so.
   *
   * Deliberately narrower than recordExport, which derives its own artifact list because an export
   * packages up everything under custody. A transfer moves the specific things the caller named;
   * sweeping the whole case would claim artifacts that never went anywhere.
   *
   * Each artifact is re-hashed for the same reason the export re-hashes: the record must state the
   * bytes that actually travelled, which is what the receiving end can be checked against.
   *
   * Unlike recordExport, an unreadable artifact is an ERROR rather than a skip — and nothing is
   * appended, not even for the artifacts that hashed fine before it. A file missing during an export
   * simply did not leave in the package; a file missing here means the caller asked to send
   * something that cannot be attested to, and half a transfer recorded as a whole one is a worse
   * chain than no entry at all. Call this AFTER the transfer succeeds, so a failed send never logs
   * one that happened.
   */
  async recordTransfer(
    caseId: string,
    opts: {
      artifactPaths: string[];
      transferredBy: string;
      destination: string;
      trigger?: string;
      /**
       * The hash of the bytes that actually left, per path, when the sender took it from the bytes it
       * sent (#1847: SCP sends a snapshot). Re-hashing the name afterwards could describe a file that
       * has changed since.
       */
      knownSha256?: Readonly<Record<string, string>>;
    },
  ): Promise<CustodyRecord[]> {
    const transferredAt = new Date().toISOString();
    const inputs: CustodyRecordInput[] = [];
    const rehash = this.rehasher(caseId);

    for (const artifactPath of new Set(opts.artifactPaths)) {
      const known = opts.knownSha256?.[artifactPath];
      let found: Rehash;
      try {
        found = known ? { sha256: known } : await rehash(artifactPath);
      } catch (err) {
        throw new Error(`cannot record transfer of "${artifactPath}": ${(err as Error).message}`);
      }
      if ("missing" in found) throw new Error(`cannot record transfer of "${artifactPath}": file not found`);
      if ("refused" in found)
        throw new Error(`cannot record transfer of "${artifactPath}": ${found.refused}`);
      if ("unreadable" in found)
        throw new Error(`cannot record transfer of "${artifactPath}": ${found.unreadable}`);
      inputs.push({
        artifactPath,
        sha256: found.sha256,
        // Only when this call hashed the file itself; a caller-supplied hash has no SHA-1 to offer.
        ...(found.sha1 ? { sha1: found.sha1 } : {}),
        caseId,
        event: "transferred",
        collectedBy: opts.transferredBy,
        collectedAt: transferredAt,
        // `source` is the chain's free-text "where" field. For a collection that is where the
        // evidence came FROM; for a transfer it is where it went — same column, read either way
        // depending on the event beside it, which is how the report appendix renders it.
        source: opts.destination,
        trigger: opts.trigger ?? "transfer",
      });
    }
    return this.appendChained(caseId, inputs);
  }

  async load(caseId: string): Promise<CustodyRecord[]> {
    return this.recordsFromLines(caseId, await this.storedLines(caseId));
  }

  private recordsFromLines(caseId: string, lines: readonly string[]): CustodyRecord[] {
    const records: CustodyRecord[] = [];
    for (const line of lines) {
      try {
        records.push(this.resolve(caseId, JSON.parse(line) as StoredCustodyRecord));
      } catch {
        // skip a malformed line
      }
    }
    return records;
  }

  /**
   * Rebuild the absolute path from wherever the case folder is NOW, so a record outlives an archive
   * or a moved cases root. A record with no marker is already absolute — that covers both external
   * evidence and everything written before the marker existed.
   */
  private resolve(caseId: string, stored: StoredCustodyRecord): CustodyRecord {
    const { relativeTo, ...rest } = stored;
    const record: CustodyRecord = {
      ...rest,
      // Records written before the chain existed have no event; they were all collections.
      event: isRecordableCustodyEvent(stored.event) ? stored.event : "collected",
    };
    if (relativeTo !== "case-dir") return record;
    return { ...record, artifactPath: join(this.cases.caseDir(caseId), stored.artifactPath) };
  }

  /**
   * Walk the log and report every place it stopped being a chain. Each line carries the hash of the
   * line before it, so editing or deleting an entry is detectable at the FOLLOWING line — the one
   * whose recorded predecessor no longer matches what is actually there.
   *
   * Two things are deliberately not breaks. Records that predate the chain carry no prevHash and are
   * skipped rather than condemned; a chained record that follows one links onto it normally. And a
   * jump in seq is fine — nextCustodySeq burns a number on a failed append by design, so gaps are
   * expected. Only a seq that fails to ADVANCE is a break: that is a replay or a rewrite.
   *
   * The links alone cannot catch truncation of the tail — lopping off the last N lines leaves a
   * perfectly valid shorter chain. So the walk also compares the log against the head pinned beside
   * it on every append (#2150). That pin sits in the same case folder, so it catches sync rollbacks,
   * partial writes and naive tampering, not an actor who rewrites both; the signed manifest
   * (#231 item 2) remains the record held outside the folder.
   */
  async verifyChain(caseId: string): Promise<CustodyChainBreak[]> {
    // Pin BEFORE log: an append landing between the two reads then shows a log ahead of its pin
    // (benign), never a pin ahead of the log (which would read as a truncation).
    const pin = await this.pinnedHead(caseId);
    const lines = await this.storedLines(caseId);
    return breaksFromLines(pin, lines);
  }

  async verifyIntegrity(caseId: string): Promise<CustodyMismatch[]> {
    const records = await this.load(caseId);
    const rehash = this.rehasher(caseId);
    const mismatches: CustodyMismatch[] = [];
    for (const record of records) {
      // A receipt has no file to re-hash; reading it as "missing" would turn every case red (#2111).
      // Nor has a deleted or detached credential (#2347), nor bytes sent out unstored (#3242).
      if (isVirtualCustodyEvent(record.event) || isReceivedPath(record.artifactPath)) continue;
      const found = await rehash(record.artifactPath);
      const base = { artifactPath: record.artifactPath, recordedSha256: record.sha256 };
      if ("missing" in found) mismatches.push({ ...base, actualSha256: null, reason: "missing" });
      // No hash for a refused path: it would be the hash of whatever protected file it now names.
      else if ("refused" in found)
        mismatches.push({ ...base, actualSha256: null, reason: "refused", detail: found.refused });
      else if ("unreadable" in found)
        mismatches.push({ ...base, actualSha256: null, reason: "unreadable", detail: found.unreadable });
      else if (found.sha256 !== record.sha256)
        mismatches.push({ ...base, actualSha256: found.sha256, reason: "hash-mismatch" });
      // SHA-1 is checked only when the record has one, and only reached when SHA-256 agrees.
      else if (record.sha1 && found.sha1 && found.sha1 !== record.sha1)
        mismatches.push({
          ...base,
          actualSha256: found.sha256,
          recordedSha1: record.sha1,
          actualSha1: found.sha1,
          reason: "hash-mismatch",
        });
    }
    return mismatches;
  }
}
