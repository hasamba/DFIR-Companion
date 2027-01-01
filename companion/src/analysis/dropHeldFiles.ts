import { randomUUID } from "node:crypto";
import { lstat, mkdir, open, readdir, realpath, rename, rm, unlink, utimes } from "node:fs/promises";
import { basename, dirname, extname, join, relative, resolve, sep } from "node:path";
import { DROP_HELD, DROP_SKIPPED } from "./dropScan.js";
import { withCaseWrite } from "../storage/caseIncarnation.js";
import { isSafeDropRelpath } from "../storage/dropRelpath.js";
import type { HuntHeldStore } from "./huntHeldStore.js";

/**
 * The files of drop/_held/ (#2755): list them, and move a drop file within drop/ keeping its path below
 * a reserved folder and its modification time. A move never overwrites (`_N` on a taken name) and
 * refuses a destination that resolves outside drop/.
 */

const posix = (p: string): string => p.replace(/\\/g, "/");

export interface HeldListing {
  rel: string;
  size: number;
  mtimeMs: number;
}

/**
 * Every regular file under drop/_held/, or another reserved folder of drop/ (links are not followed).
 * Hidden and empty files are not listed: a file still being written has a hidden name, and an empty one
 * is a name another write has only reserved (#4442).
 */
export async function listHeld(dropDir: string, folder: string = DROP_HELD): Promise<HeldListing[]> {
  const root = join(dropDir, folder);
  const out: HeldListing[] = [];
  const walk = async (dir: string): Promise<void> => {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const full = join(dir, e.name);
      if (e.isDirectory()) await walk(full);
      else if (e.isFile() && !e.name.startsWith(".")) {
        const st = await lstat(full).catch(() => null);
        if (st?.isFile() && st.size > 0)
          out.push({ rel: posix(relative(dropDir, full)), size: st.size, mtimeMs: st.mtimeMs });
      }
    }
  };
  await walk(root);
  return out;
}

/** The free path for `rel` (adding `_N` before the extension when it is taken). */
async function freeTarget(dropDir: string, rel: string): Promise<string> {
  const target = join(dropDir, ...rel.split("/"));
  const ext = extname(target);
  const stem = target.slice(0, target.length - ext.length);
  for (let n = 0; n < 1000; n++) {
    const path = n === 0 ? target : `${stem}_${n}${ext}`;
    const taken = await lstat(path).then(
      () => true,
      () => false,
    );
    if (!taken) return path;
  }
  throw new Error(`no free name for ${rel}`);
}

/**
 * One promise chain per source file (#3291): two moves of the same file (a double-click, or two analysts
 * deciding one held file) run one at a time, so the second finds the source gone and gets the clean
 * "already decided" refusal. Exclusion then no longer rests on the file system making two renames of
 * one source atomic against each other, which Windows CI showed it does not always do.
 */
const moveChains = new Map<string, Promise<void>>();

async function oneMoveAtATime<T>(key: string, run: () => Promise<T>): Promise<T> {
  const next = (moveChains.get(key) ?? Promise.resolve()).then(run);
  const tail = next.then(
    () => undefined,
    () => undefined,
  );
  moveChains.set(key, tail);
  try {
    return await next;
  } finally {
    if (moveChains.get(key) === tail) moveChains.delete(key);
  }
}

/**
 * Move one drop file from `fromRel` to `toRel` (both relative to drop/), keeping its modification time.
 * Never overwrites; returns where it landed (relative to drop/).
 */
export async function moveWithinDrop(dropDir: string, fromRel: string, toRel: string): Promise<string> {
  if (!isSafeDropRelpath(fromRel) || !isSafeDropRelpath(toRel))
    throw new Error("unsafe drop path (security)");
  const from = join(dropDir, ...fromRel.split("/"));
  return oneMoveAtATime(resolve(from), () => moveOnce(dropDir, from, fromRel, toRel));
}

async function moveOnce(dropDir: string, from: string, fromRel: string, toRel: string): Promise<string> {
  return withCaseWrite(dropDir, async () => {
    const st = await lstat(from);
    if (!st.isFile()) throw new Error(`${fromRel} is not a regular file`);
    // The source's folders must resolve inside drop/ too: a linked folder must not bring a file in.
    const [dropReal, fromParent] = await Promise.all([realpath(dropDir), realpath(dirname(from))]);
    if (fromParent !== dropReal && !fromParent.startsWith(dropReal + sep))
      throw new Error(`refused to move a file from outside drop/ (security): ${fromRel}`);
    await mkdir(dirname(join(dropDir, ...toRel.split("/"))), { recursive: true });
    const target = await freeTarget(dropDir, toRel);
    const [realDrop, realParent] = await Promise.all([realpath(dropDir), realpath(dirname(target))]);
    if (realParent !== realDrop && !realParent.startsWith(realDrop + sep))
      throw new Error(`refused to move outside drop/ (security): ${toRel}`);
    // Reserve the name exclusively, then rename over the reservation (never follows a link).
    const handle = await open(target, "wx");
    await handle.close();
    try {
      await rename(from, target);
    } catch (err) {
      // The reservation was created by this call (`wx`), so removing it never touches another file (#2767).
      await unlink(target).catch(() => undefined);
      throw err;
    }
    await utimes(target, st.atime, st.mtime).catch(() => undefined);
    return posix(relative(dropDir, target));
  });
}

/** Where a held file goes on Import anyway (back to its drop path) or Skip (under `_skipped/`). */
export function releaseTarget(heldRel: string, decision: "import" | "skip"): string {
  const inDrop = heldRel.slice(`${DROP_HELD}/`.length);
  return decision === "import" ? inDrop : `${DROP_SKIPPED}/${inDrop}`;
}

export interface HeldDecisionResult {
  rel: string;
  to?: string;
  error?: string;
}

/** A hidden or empty file is a write in progress (#4442): the list leaves it out, a decision refuses it. */
async function isUnfinished(path: string): Promise<boolean> {
  return basename(path).startsWith(".") || (await lstat(path)).size === 0;
}

/**
 * Carry out the analyst's decision on one held file (#2755): move it back into drop/ (import) or to
 * `_skipped/` (skip), approve it where it can be imported from (its drop path; for Skip, once moved back
 * out of `_skipped/`), and remember a bundle hunt's decision for its later collects.
 */
export async function decideHeldFile(
  store: HuntHeldStore,
  caseId: string,
  dropDir: string,
  rel: string,
  decision: "import" | "skip",
): Promise<HeldDecisionResult> {
  if (!isSafeDropRelpath(rel) || !rel.startsWith(`${DROP_HELD}/`)) return { rel, error: "not a held file" };
  const info = (await store.load(caseId)).held.find((h) => h.rel === rel);
  try {
    if (await isUnfinished(join(dropDir, ...rel.split("/")))) return { rel, error: "not a held file" };
    const to = await moveWithinDrop(dropDir, rel, releaseTarget(rel, decision));
    const st = await lstat(join(dropDir, ...to.split("/")));
    const approvedPath = decision === "import" ? to : to.slice(`${DROP_SKIPPED}/`.length);
    await store.approve(caseId, { relpath: approvedPath, size: st.size, mtimeMs: st.mtimeMs }, rel);
    if (info?.origin === "hunt" && info.huntId)
      await store.decideHunt(caseId, info.huntId, info.artifact, decision);
    return { rel, to };
  } catch (err) {
    return { rel, error: decisionError(err) };
  }
}

/**
 * The refusal for a decision that lost to another one on the same held file (#2767): a plain sentence
 * without the server's paths. Any other failure keeps its own message.
 */
function decisionError(err: unknown): string {
  const code = (err as NodeJS.ErrnoException).code;
  if (code === "ENOENT") return "already decided: the file is no longer held";
  if (code === "EEXIST") return "already being decided by another request";
  return (err as Error).message;
}

/**
 * Write a held file's text atomically (temp + rename, replacing an earlier version of the same file).
 * The temp name is unique per save, so a leftover from a crash never blocks the next one (#2764).
 */
export async function writeHeldText(dropDir: string, heldRel: string, text: string): Promise<void> {
  if (!isSafeDropRelpath(heldRel) || !heldRel.startsWith(`${DROP_HELD}/`))
    throw new Error("unsafe held path");
  await withCaseWrite(dropDir, async () => {
    const target = join(dropDir, ...heldRel.split("/"));
    await mkdir(dirname(target), { recursive: true });
    const [realDrop, realParent] = await Promise.all([realpath(dropDir), realpath(dirname(target))]);
    if (!realParent.startsWith(realDrop + sep)) throw new Error("refused to write outside drop/ (security)");
    const tmp = join(dirname(target), `.${basename(target)}.${randomUUID()}.tmp`);
    try {
      const h = await open(tmp, "wx");
      try {
        await h.writeFile(text, "utf8");
      } finally {
        await h.close();
      }
      await rename(tmp, target);
    } catch (e) {
      await rm(tmp, { force: true });
      throw e;
    }
  });
}
