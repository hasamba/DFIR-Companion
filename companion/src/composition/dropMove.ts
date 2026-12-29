/**
 * Move one handled file out of the watched area of drop/ (#416, #2281), lifted out of dropFolder.ts by #4334.
 * The caller holds the case-write admission (#1855).
 */
import { dirname, extname, join, relative } from "node:path";
import { lstat, mkdir, realpath, rename, rm, stat, type FileHandle } from "node:fs/promises";
import { FileTooLargeError } from "../storage/boundedRead.js";
import { copyHandleBounded } from "../storage/handleCopy.js";
import { isSafeDropRelpath } from "../storage/dropRelpath.js";
import { LinkGuardError, openNoFollow, withReadRoot } from "../storage/noFollowRead.js";
import { leavesBase } from "../storage/pathContainment.js";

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

/** A move refused for where it would take the file, or what it would take: a security refusal. */
export class DropMoveRefusedError extends Error {}

/**
 * Refuses a destination folder that a link places outside drop/ (#4357). Judged on its nearest existing
 * part, so it can run before the mkdir; lstat finds a link that leads nowhere, and realpath refuses it.
 */
async function refuseOutsideDrop(dropDir: string, folder: string): Promise<void> {
  const exists = (path: string): Promise<boolean> =>
    lstat(path).then(
      () => true,
      () => false,
    );
  let nearest = folder;
  while (!(await exists(nearest)) && dirname(nearest) !== nearest) nearest = dirname(nearest);
  const real = await realpath(nearest).catch(() => null);
  if (real === null || leavesBase(relative(await realpath(dropDir), real))) {
    throw new DropMoveRefusedError("refused to move outside the drop folder (security)");
  }
}

export function moveDropFileAdmitted(dropDir: string, relpath: string, destFolder: string): Promise<void> {
  return withReadRoot(dropDir, () => moveWithinRoot(dropDir, relpath, destFolder));
}

async function moveWithinRoot(dropDir: string, relpath: string, destFolder: string): Promise<void> {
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
  await refuseOutsideDrop(dropDir, dirname(dest)); // before the mkdir: no folder is made outside
  await mkdir(dirname(dest), { recursive: true });
  await refuseOutsideDrop(dropDir, dirname(dest));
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
      throw new DropMoveRefusedError(`${e.kind} detected in drop folder — refused to move (security)`);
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
