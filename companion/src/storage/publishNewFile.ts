// Create a file that is never seen half written and never replaces another one (#4436).
//
// `open(path, "wx")` followed by a write refuses an existing name, but the name exists, empty, before
// the bytes do: a reader that lists the folder in that moment parses nothing. atomicWrite has the
// opposite problem, its rename replaces. Here the bytes are written and fsynced under a temp name
// first and then published with a hard link, which is atomic and fails on an existing name.
import { link, lstat, open, unlink } from "node:fs/promises";
import { dirname } from "node:path";
import { StateLock } from "../analysis/stateLock.js";
import { atomicTempPath, renameRetryingLocks } from "./atomicWrite.js";

// A folder fsync some platforms refuse: Windows cannot open a directory for writing (EPERM/EISDIR)
// and some filesystems reject fsync on one (EINVAL, ENOTSUP). There the folder sync is best effort —
// the file itself is already synced, and nothing more can be done from Node. Any other error fails.
const NO_DIR_FSYNC_CODES = new Set(["EPERM", "EISDIR", "EINVAL", "ENOTSUP", "EOPNOTSUPP"]);

// One publication per target at a time in this process. The link and the fallback share it: a link
// made between another caller's check and rename would be replaced.
const publishLock = new StateLock();

function errCode(err: unknown): string | undefined {
  return (err as NodeJS.ErrnoException | undefined)?.code;
}

export async function syncPath(path: string, flags: string): Promise<void> {
  const fh = await open(path, flags);
  try {
    await fh.sync();
  } finally {
    await fh.close();
  }
}

export async function syncDir(dir: string): Promise<void> {
  try {
    await syncPath(dir, "r");
  } catch (err) {
    if (!NO_DIR_FSYNC_CODES.has(errCode(err) ?? "")) throw err;
  }
}

/** Write `data` to a NEW file at `tmp` and fsync it, so the bytes are on disk before any other name
 *  for them is published. */
export async function writeSynced(tmp: string, data: string | Uint8Array): Promise<void> {
  const fh = await open(tmp, "wx");
  try {
    await fh.writeFile(data);
    await fh.sync();
  } finally {
    await fh.close();
  }
}

/** Hard-link `tmp` to `target`: true when published, false when the name is taken. Throws where the
 *  filesystem cannot link; the caller chooses what to do there. */
export async function linkIfFree(tmp: string, target: string): Promise<boolean> {
  try {
    await link(tmp, target);
    return true;
  } catch (err) {
    if (errCode(err) === "EEXIST") return false;
    throw err;
  }
}

// A Windows scanner or sync client can hold the new file for a few ms. Nothing sweeps a temp left in a
// case folder, so try a few times; after that the leftover is harmless and the case walkers skip it.
const CLEANUP_ATTEMPTS = 5;
const CLEANUP_LOCK_CODES = new Set(["EPERM", "EBUSY", "EACCES"]);

async function removeTemp(tmp: string): Promise<void> {
  for (let attempt = 1; attempt <= CLEANUP_ATTEMPTS; attempt++) {
    try {
      await unlink(tmp);
      return;
    } catch (err) {
      // ENOENT after a rename. A cleanup failure never replaces the outcome of the publication.
      if (!CLEANUP_LOCK_CODES.has(errCode(err) ?? "")) return;
      await new Promise((r) => setTimeout(r, 20 * attempt));
    }
  }
}

async function exists(path: string): Promise<boolean> {
  try {
    await lstat(path);
    return true;
  } catch (err) {
    if (errCode(err) === "ENOENT") return false;
    throw err;
  }
}

// The rename is the fallback for FAT/exFAT, some network shares and container volumes, and a Windows
// lock that fails the link. It also shows readers only a whole file, but it would replace: so the
// name is checked first. That holds against writers in this process (publishLock); a second server on
// the same cases folder is already refused at startup (auth/writerGuard.ts). A real fault is raised
// by the rename itself.
async function placeIfFree(tmp: string, target: string): Promise<boolean> {
  return publishLock.runExclusive(target, async () => {
    try {
      return await linkIfFree(tmp, target);
    } catch {
      if (await exists(target)) return false;
      await renameRetryingLocks(tmp, target);
      return true;
    }
  });
}

/**
 * Write `data` to `target` only if nothing is there. Readers see no file or the whole file. Resolves
 * false when the name is taken, leaving that file untouched. The file and (best effort, see
 * NO_DIR_FSYNC_CODES) its folder entry are fsynced before it resolves true.
 *
 * Does not check the case's write guard: a caller inside a case folder wraps this in
 * CaseStore.withCaseWrite.
 */
export async function publishNewFile(target: string, data: string | Uint8Array): Promise<boolean> {
  // The atomicWrite temp shape, so a crash's leftover is never listed as a record or archived.
  const tmp = atomicTempPath(target);
  try {
    await writeSynced(tmp, data);
    const published = await placeIfFree(tmp, target);
    if (published) await syncDir(dirname(target));
    return published;
  } finally {
    await removeTemp(tmp);
  }
}
