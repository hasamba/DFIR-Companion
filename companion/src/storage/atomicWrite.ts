import { writeFile as fsWriteFile, rename as fsRename, unlink as fsUnlink } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { beginCaseWrite } from "./caseIncarnation.js";

// fs error codes that mean "the file is briefly locked by another process" on Windows. A
// syncing client (Dropbox / OneDrive), antivirus, or the search indexer can hold a file open
// for a few ms exactly when we try to rename over it — so the atomic `rename(tmp → target)`
// throws EPERM/EBUSY/EACCES even though the write itself is fine. Retrying clears it. (This
// bites when DFIR_CASES_ROOT lives inside a synced folder and JSON sidecars are written rapidly.)
const TRANSIENT_LOCK = new Set(["EPERM", "EBUSY", "EACCES"]);

// How many times to retry the rename before giving up. The backoff is linear and capped at
// BACKOFF_CAP_MS, so the default 20 retries ≈ 8.4s of total wait — enough to ride out a Defender
// real-time scan or search-indexer handle on a large sidecar can outlast a short retry budget.
// Operators
// on especially aggressive AV / slow disks can raise it via DFIR_ATOMIC_WRITE_RETRIES.
const DEFAULT_RETRIES = 20;
const BACKOFF_CAP_MS = 1000;

// Retry count from DFIR_ATOMIC_WRITE_RETRIES (positive integer), else DEFAULT_RETRIES. An unset,
// zero, negative, or unparseable value keeps the default so a typo can't silently disable retries.
export function atomicWriteRetries(): number {
  const n = Number(process.env.DFIR_ATOMIC_WRITE_RETRIES);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : DEFAULT_RETRIES;
}

// The suffix appended to build the temp file, and the pattern that recognizes one again. These are
// deliberately adjacent: the whole-case export walks the case directory while the app is still
// writing to it, and has to tell "a write is in flight" apart from "this is case content". If the
// two ever drift, the export goes back to tripping over temp files (see caseExportArchive.ts).
//
// The pattern matches ONLY the uuid-suffixed shape below, never a bare ".tmp". A case directory
// holds evidence an analyst imported, and a malware sample named "payload.tmp" is entirely
// ordinary — dropping it from an archive because of its extension is exactly the silent evidence
// loss a forensic export must never produce.
const TEMP_SUFFIX_PATTERN = /\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.tmp$/i;

function tempPathFor(target: string): string {
  return `${target}.${randomUUID()}.tmp`;
}

/**
 * A temp path for `target` in the same form atomicWrite uses.
 *
 * Exported so a multi-file publication (reports/reportGeneration.ts) can stage its artifacts under
 * names the rest of the system ALREADY understands as a write in progress — caseTransientPaths.ts
 * skips exactly this shape, so a staged generation can never be mistaken for case content or end up
 * in an archive.
 */
export function atomicTempPath(target: string): string {
  return tempPathFor(target);
}

/** True when `path` is a temp file atomicWrite created — a write in progress, not case content. */
export function isAtomicWriteTempPath(path: string): boolean {
  return TEMP_SUFFIX_PATTERN.test(path);
}

export interface AtomicWriteDeps {
  writeFile?: (path: string, content: string | Uint8Array) => Promise<void>;
  rename?: (from: string, to: string) => Promise<void>;
  unlink?: (path: string) => Promise<void>;
  sleep?: (ms: number) => Promise<void>;
  retries?: number;
  // Called once with the number of retries used when a write only succeeded after retrying, so the
  // server can surface a "state dir is contended (AV/indexer?)" warning. Never called on first-try
  // success or on final failure (that path throws). Best-effort: exceptions here are ignored.
  onRetry?: (attempts: number) => void;
  // false skips the late-write check (#1855). Only for a creator that holds the case lock while it
  // stamps a new case.json (CaseStore.stampNewGeneration); every other writer is checked.
  caseGuard?: boolean;
  // File mode for the temp file the default writer creates (e.g. 0o600 for a file holding a
  // secret, #3358). The rename keeps it. Unset → the umask default, as every case record wants.
  // Ignored by an injected writeFile and mostly by Windows.
  mode?: number;
}

// Write `content` to `target` atomically: write a temp file, then rename it over the target.
// The rename is retried with a short backoff on a transient Windows lock, so a Dropbox/
// OneDrive-synced cases/ dir doesn't fail analysis with EPERM. A non-transient error (or a
// lock that won't clear within the retry budget) is rethrown.
//
// The temp file gets a UNIQUE name per call (a uuid suffix). Without this, two concurrent
// saves of the same JSON sidecar share one `${target}.tmp`,
// clobber each other's bytes, and leave a corrupted file — valid JSON followed by the tail of
// the other write — which then breaks every endpoint that loads state. A unique tmp means each
// write lands in its own file and the final `rename` replaces the target atomically; the worst
// case is a lost update (last writer wins), never a malformed file.
//
// THE GUARANTEE IS ATOMIC, NOT DURABLE (#2262). Readers see either the old file or the whole new
// one, never a half-written mix — across concurrent writers and a process crash. Nothing is
// fsynced, so after a power loss or OS crash the target can come back empty or stale: the rename
// may reach the disk before the temp file's bytes do. That is a deliberate tradeoff — fsync on
// every sidecar save is costly on Windows and on synced folders, and no writer here relies on
// surviving a power cut. A caller that needs durability must add it itself.
export async function atomicWrite(
  target: string,
  content: string | Uint8Array,
  deps: AtomicWriteDeps = {},
): Promise<void> {
  const write = deps.writeFile ?? defaultWriter(deps.mode);
  const rename = deps.rename ?? fsRename;
  const unlink = deps.unlink ?? fsUnlink;
  const sleep = deps.sleep ?? ((ms) => new Promise<void>((r) => setTimeout(r, ms)));
  const retries = deps.retries ?? atomicWriteRetries();

  // A deleted, replaced or moved case refuses the write before the temp file exists (#1855).
  const release = deps.caseGuard === false ? () => undefined : beginCaseWrite(target);
  try {
    await writeThenRename(target, content, { write, rename, unlink, sleep, retries, onRetry: deps.onRetry });
  } finally {
    release();
  }
}

function defaultWriter(mode: number | undefined): (p: string, c: string | Uint8Array) => Promise<void> {
  if (mode === undefined) {
    return (p, c) => (typeof c === "string" ? fsWriteFile(p, c, "utf8") : fsWriteFile(p, c));
  }
  return (p, c) =>
    typeof c === "string" ? fsWriteFile(p, c, { encoding: "utf8", mode }) : fsWriteFile(p, c, { mode });
}

export interface RenameRetryIo {
  rename?: (from: string, to: string) => Promise<void>;
  sleep?: (ms: number) => Promise<void>;
  retries?: number;
  onRetry?: (attempts: number) => void;
}

/**
 * `rename(from → to)`, retried with atomicWrite's linear backoff while it fails with a transient
 * Windows lock (EPERM/EBUSY/EACCES — Defender, the search indexer, a sync client or a reader holding
 * a handle for a few ms). Any other error, or a lock that outlasts the budget, is rethrown as is.
 *
 * Exported for writers that need the rename without atomicWrite's write step — the cloud collection
 * fs (integrations/cloudCollect/collectFs.ts) fsyncs its own temp file and folder, which atomicWrite
 * deliberately does not (#2370).
 */
export async function renameRetryingLocks(from: string, to: string, io: RenameRetryIo = {}): Promise<void> {
  const rename = io.rename ?? fsRename;
  const sleep = io.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const retries = io.retries ?? atomicWriteRetries();
  for (let attempt = 0; ; attempt++) {
    try {
      await rename(from, to);
      if (attempt > 0) {
        try {
          io.onRetry?.(attempt);
        } catch {
          /* observability is best-effort */
        }
      }
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code ?? "";
      if (attempt >= retries || !TRANSIENT_LOCK.has(code)) throw err;
      await sleep(Math.min(BACKOFF_CAP_MS, 40 * (attempt + 1))); // linear backoff, capped at 1s
    }
  }
}

interface WriteIo {
  write: (path: string, content: string | Uint8Array) => Promise<void>;
  rename: (from: string, to: string) => Promise<void>;
  unlink: (path: string) => Promise<void>;
  sleep: (ms: number) => Promise<void>;
  retries: number;
  onRetry?: (attempts: number) => void;
}

async function writeThenRename(target: string, content: string | Uint8Array, io: WriteIo): Promise<void> {
  const tmp = tempPathFor(target);
  try {
    await io.write(tmp, content); // a full disk leaves half a file, which the catch removes
    await renameRetryingLocks(tmp, target, io);
  } catch (err) {
    // Best-effort cleanup of the orphaned temp file so failed writes don't litter the
    // state dir. Ignore ENOENT — the rename may have partially succeeded or another caller
    // already cleaned up.
    await io.unlink(tmp).catch(() => {});
    throw err;
  }
}
