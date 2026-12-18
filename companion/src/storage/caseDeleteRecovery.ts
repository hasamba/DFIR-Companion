/**
 * Crash-safe case delete (#3784).
 *
 * Deleting a case used to be one recursive rm of its folder. A server killed mid-rm (a case of
 * 40-55k files takes a while) could remove case.json first and leave the rest: a folder no listing
 * shows, Delete refuses ("no case.json"), and nothing ever cleaned up — evidence the analyst asked
 * to delete stayed on disk, and the state that outlives a case (roles, jobs, links) survived too.
 *
 * Now the folder is first MOVED into `<casesRoot>/.deleting/<caseId>` — one atomic rename on the
 * same filesystem — and only then removed. After the move the case is gone from every reader
 * exactly as before; a crash leaves only the tombstone, which names the case. Startup finishes it:
 * removes the tombstone and clears the state that outlived the case. Dot-prefixed like
 * `.export-staging`, so it is never a valid case id and holds no case.json.
 *
 * The tombstone folder is gone once its files are, but the state that outlives the case (roles,
 * jobs, links) is cleared only after that. So a marker file `.deleting/.pending/<caseId>`, written
 * before the move, stays until that cleanup has run and is removed LAST: a kill between the rm and
 * the cleanup still leaves the marker, and startup runs the cleanup for it.
 *
 * A folder left by a crash BEFORE this fix has no tombstone, so there is no proof it was a delete
 * (it could be a hand-copied folder): startup only names it in the log, never removes it.
 */
import { mkdir, readdir, rename, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { CaseStore } from "./caseStore.js";
import { ARCHIVED_DIRNAME } from "./caseIncarnation.js";
import { getServerLogger } from "../logging/serverLogger.js";

export const DELETING_DIRNAME = ".deleting";
/** Under DELETING_DIRNAME: one empty marker file per delete whose external cleanup has not run yet. */
const PENDING_DIRNAME = ".pending";

const pendingDir = (root: string) => join(root, DELETING_DIRNAME, PENDING_DIRNAME);

async function markDeletePending(root: string, caseId: string): Promise<void> {
  await mkdir(pendingDir(root), { recursive: true });
  await writeFile(join(pendingDir(root), caseId), "", "utf8");
}

/** The delete of `caseId` is complete, its external cleanup included: drop its marker. */
export async function clearDeletePending(root: string, caseId: string): Promise<void> {
  await rm(join(pendingDir(root), caseId), { force: true });
}

/** Folders in the cases root that are not cases and never have a case.json. */
const NON_CASE_DIRS = new Set([ARCHIVED_DIRNAME, "preflight"]);

type Remover = (path: string) => Promise<void>;
const removeTree: Remover = (path) => rm(path, { recursive: true, force: true });

/**
 * Move a case folder into its tombstone, then remove the tombstone. A failure of the move falls
 * back to the old in-place rm (so a delete that worked before still works); a failure of the rm
 * after the move is logged, not thrown — the case is already gone, and startup finishes the rm.
 */
export async function removeCaseFolder(
  root: string,
  caseId: string,
  dir: string,
  remove: Remover = removeTree,
): Promise<void> {
  const tombstones = join(root, DELETING_DIRNAME);
  const tombstone = join(tombstones, caseId);
  try {
    await mkdir(tombstones, { recursive: true });
    await removeTree(tombstone); // a stale tombstone of the same id is already-deleted data
    await markDeletePending(root, caseId); // removed by the caller once the cleanup has run
    await rename(dir, tombstone);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      await clearDeletePending(root, caseId);
      throw err;
    }
    getServerLogger().warn(
      `[delete] case=${caseId}: could not move the folder aside (${(err as Error).message}); removing it in place`,
    );
    await rm(dir, { recursive: true });
    return;
  }
  try {
    await remove(tombstone);
  } catch (err) {
    getServerLogger().warn(
      `[delete] case=${caseId}: deleted, but its files at ${tombstone} could not be removed yet (${(err as Error).message}); the next start removes them`,
    );
  }
}

async function listNames(dir: string, keep: (isDir: boolean) => boolean): Promise<string[]> {
  try {
    const entries = await readdir(dir, { withFileTypes: true });
    return entries.filter((e) => !e.name.startsWith(".") && keep(e.isDirectory())).map((e) => e.name);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
}

/** Every id with a tombstone folder or a pending-cleanup marker. */
async function listTombstones(root: string): Promise<string[]> {
  const folders = await listNames(join(root, DELETING_DIRNAME), (isDir) => isDir);
  const markers = await listNames(pendingDir(root), (isDir) => !isDir);
  return [...new Set([...folders, ...markers])];
}

/**
 * Finish every delete a crash interrupted: remove its tombstone, then run `cleanup` for the id —
 * unless a live case of that id exists again (an import or reseed brought it back), whose state
 * must not be revoked (#1826) — and only then drop its marker. A failure leaves the marker, so the
 * next start tries again. Best-effort per entry; returns how many finished.
 */
export async function finishInterruptedDeletes(
  store: CaseStore,
  cleanup: (caseId: string) => Promise<void>,
  onError: (caseId: string, err: Error) => void,
): Promise<number> {
  let finished = 0;
  for (const caseId of await listTombstones(store.casesRoot)) {
    try {
      await markDeletePending(store.casesRoot, caseId); // a tombstone a pre-marker build left
      await removeTree(join(store.casesRoot, DELETING_DIRNAME, caseId));
      if (!(await store.caseExists(caseId))) await cleanup(caseId);
      await clearDeletePending(store.casesRoot, caseId);
      finished += 1;
    } catch (err) {
      onError(caseId, err as Error);
    }
  }
  return finished;
}

async function isOrphan(dir: string): Promise<boolean> {
  const names = await readdir(dir).catch(() => [] as string[]);
  if (names.length === 0 || names.includes("case.json")) return false;
  return true;
}

async function orphansIn(dir: string, skip: ReadonlySet<string>): Promise<string[]> {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
  const out: string[] = [];
  for (const e of entries) {
    if (!e.isDirectory() || skip.has(e.name) || e.name.startsWith(".")) continue;
    const path = join(dir, e.name);
    if (await isOrphan(path)) out.push(path);
  }
  return out;
}

/**
 * Non-empty case-like folders with no case.json — likely a delete interrupted before #3784 left a
 * tombstone. Read-only: the caller only reports them.
 */
export async function findLegacyOrphanFolders(root: string): Promise<string[]> {
  const active = await orphansIn(root, NON_CASE_DIRS);
  const archived = await orphansIn(join(root, ARCHIVED_DIRNAME), new Set());
  return [...active, ...archived];
}
