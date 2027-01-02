/**
 * Per-row reading for the per-case side files that hold a JSON array of analyst rows (comments,
 * finding workflow, notebook, saved hunts, playbook tasks, …), and a copy-aside of a damaged file
 * before the first write replaces it (#3188).
 *
 * `z.array(row).catch([])` turns ONE row the current schema rejects (a hand edit, a sync conflict,
 * a backup from another version) into an empty list, and the next load→modify→save then writes
 * that empty list back: every valid row is gone. `lenientRows` keeps each row that parses and drops
 * only the bad ones; `preserveIfDamaged` keeps the original bytes as `<file>.corrupt-<stamp>`
 * so a dropped row can still be recovered by hand.
 *
 * The same copy protects every other side file that a store reads leniently (`replaceStateFile`):
 * a damaged file loads as empty, and the next write would replace it. Each copy is announced to
 * the listeners of `onDamagedCopy`, which is how the analyst hears about it.
 */
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { copyFile, open, readFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { z } from "zod";
import { atomicWrite } from "./atomicWrite.js";
import { withCaseWrite } from "./caseIncarnation.js";
import { isReadOnlyScope } from "./readOnlyScope.js";
import { readFileNoFollow } from "./noFollowRead.js";
import { getServerLogger } from "../logging/serverLogger.js";
import { StateFileCorruptError } from "./stateFileCorrupt.js";

/**
 * Field names that carry a decision or a safety setting. A damaged one is never dropped to its
 * default: the whole row stays out, and the copy holds it, so nothing is reopened, unmasked,
 * unlocked or run that the saved value said otherwise about.
 */
const DECIDES =
  /status|state|lock|closed|mask|exclu|false|verdict|outcome|decision|enabled|disabled|dismiss|approv|suppress|autorun|hidden|archived|pinned|resolved|done|reviewed|remov|label|reason|match|severity|confidence|kind|type|touched|review|defer|exhaust|restor|contain|execut/i;

/**
 * `value` read through `row`. When exactly one field is damaged, that field decides nothing and the
 * row is whole without it (it is optional), the row is kept without the field.
 */
function readRow<T extends z.ZodTypeAny>(
  row: T,
  value: unknown,
): z.SafeParseReturnType<unknown, z.output<T>> {
  const parsed = row.safeParse(value);
  if (parsed.success || !value || typeof value !== "object" || Array.isArray(value)) return parsed;
  const damaged = new Set(parsed.error.issues.map((issue) => issue.path[0]));
  const [field] = damaged;
  if (damaged.size !== 1 || typeof field !== "string" || DECIDES.test(field)) return parsed;
  const rest = Object.fromEntries(Object.entries(value).filter(([key]) => key !== field));
  const again = row.safeParse(rest);
  return again.success ? again : parsed;
}

/** An array schema that keeps every row `row` accepts and drops the rest. A non-array reads as []. */
export function lenientRows<T extends z.ZodTypeAny>(row: T) {
  return z
    .array(z.unknown())
    .catch([])
    .transform((rows) =>
      rows.flatMap((value): z.output<T>[] => {
        const parsed = readRow(row, value);
        return parsed.success ? [parsed.data] : [];
      }),
    );
}

/** The same for a map keyed by id: each entry `row` accepts is kept. A non-object reads as {}. */
export function lenientMap<T extends z.ZodTypeAny>(row: T) {
  return z
    .record(z.string(), z.unknown())
    .catch({})
    .transform((map) =>
      Object.fromEntries(
        Object.entries(map).flatMap(([key, value]): [string, z.output<T>][] => {
          const parsed = readRow(row, value);
          return parsed.success ? [[key, parsed.data]] : [];
        }),
      ),
    );
}

/** No colons in the stamp: Windows. */
function corruptCopyPath(path: string): string {
  return `${path}.corrupt-${new Date().toISOString().replace(/[:.]/g, "-")}`;
}

type DamagedCopyListener = (path: string, copy: string) => void;
const listeners = new Map<string, DamagedCopyListener>();

/** Hear about every damaged file kept aside. One listener per key; registering again replaces it. */
export function onDamagedCopy(key: string, listener: DamagedCopyListener): void {
  listeners.set(key, listener);
}

/**
 * Copy `path` aside as `<path>.corrupt-<stamp>`, as one admitted case write, so a deleted case's
 * folder is never recreated. Returns the copy's path.
 */
export async function keepDamagedCopy(path: string): Promise<string> {
  const copy = corruptCopyPath(path);
  await withCaseWrite(copy, () => copyFile(path, copy));
  for (const listener of listeners.values()) listener(path, copy);
  return copy;
}

/** A `readable` check for a file holding an array of rows: false when `row` rejects any of them. */
export function everyRow(row: z.ZodTypeAny): (value: unknown) => boolean {
  return (value) => !isDamaged(value, row);
}

/** A JSON value that is an object, not null and not an array. */
export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** True when `raw` is not an array, or holds a row `row` rejects. */
function isDamaged(raw: unknown, row: z.ZodTypeAny): boolean {
  return !Array.isArray(raw) || raw.some((value) => !row.safeParse(value).success);
}

// The damaged content already kept, per path: one damage makes one copy however often it is read.
const kept = new Map<string, { digest: string; copy: Promise<string> }>();

async function keepOnce(path: string, text: string, why: string): Promise<string> {
  const digest = createHash("sha256").update(text).digest("hex");
  const seen = kept.get(path);
  if (seen?.digest === digest) {
    const earlier = await seen.copy;
    if (existsSync(earlier)) return earlier;
  }
  getServerLogger().warn(`${path} is damaged: ${why}`); // once, with its copy
  const copy = keepDamagedCopy(path);
  kept.set(path, { digest, copy });
  copy.catch(() => {
    // Nothing to report here: the caller gets the failure. Forget it, so the next read tries again.
    kept.delete(path);
  });
  return copy;
}

/** What a state file holds, and whether its content is damaged. */
export interface KeptRead {
  /** The parsed value; undefined when the file is missing or is not JSON. */
  value: unknown;
  damaged: boolean;
  /** Where the damaged content was kept by this read's rules; null when nothing was copied. */
  copy: string | null;
}

async function readKeeping(
  path: string,
  readable: (value: unknown) => boolean,
  mayCopy: () => Promise<boolean>,
): Promise<KeptRead> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT")
      return { value: undefined, damaged: false, copy: null };
    throw err;
  }
  let value: unknown;
  let why = "its content has the wrong shape";
  try {
    value = JSON.parse(text);
    if (readable(value)) return { value, damaged: false, copy: null };
  } catch (err) {
    why = (err as Error).message;
  }
  return { value, damaged: true, copy: (await mayCopy()) ? await keepOnce(path, text, why) : null };
}

/**
 * Whether a READ may add a copy beside `path`. A preview changes nothing (#3902), and a read never
 * changes a closed or archived case (#2437). Nothing is lost: the file is only read there, and a
 * write, were one made, keeps its own copy first.
 */
async function readMayCopy(path: string): Promise<boolean> {
  if (isReadOnlyScope()) return false;
  try {
    const meta = JSON.parse(String(await readFileNoFollow(join(dirname(path), "..", "case.json")))) as {
      status?: unknown;
    };
    return meta.status !== "closed" && meta.status !== "archived";
  } catch {
    // No readable case record beside it (a server-wide file): nothing marks it frozen.
    return true;
  }
}

/**
 * Read a state file. Content that is not JSON, or that `readable` rejects, is copied aside at this
 * read, before anything uses the empty value a caller puts in its place. A file that cannot be read,
 * or cannot be copied, throws: the caller never goes on, or writes, without the original being safe.
 */
export async function readStateKeeping(
  path: string,
  readable: (value: unknown) => boolean,
): Promise<KeptRead> {
  return readKeeping(path, readable, () => readMayCopy(path));
}

/**
 * Before a write: keep a copy of a file that is unparseable or that `readable` rejects. A missing file
 * does nothing. Returns the copy's path, or null when none was needed.
 */
export async function keepIfUnreadable(
  path: string,
  readable: (value: unknown) => boolean,
): Promise<string | null> {
  return (await readKeeping(path, readable, async () => true)).copy;
}

/**
 * The same for a file too large to parse twice: only its start is read, and it is kept when it does
 * not begin as a JSON object. For a store whose own read already refuses text that does not parse.
 */
export async function keepIfNotObjectText(path: string): Promise<string | null> {
  let start: string;
  try {
    const handle = await open(path, "r");
    try {
      const { buffer, bytesRead } = await handle.read(Buffer.alloc(64), 0, 64, 0);
      start = buffer.toString("utf8", 0, bytesRead);
    } finally {
      await handle.close();
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw err;
  }
  return start.trimStart().startsWith("{") ? null : keepDamagedCopy(path);
}

/**
 * Before a store rewrites `path`: keep a copy of a file that is unparseable, not an array, or holds a
 * row `row` rejects. Call it inside the store's own lock, right before the write. After that write
 * the file is clean, so only the first write after the damage makes a copy.
 */
export async function preserveIfDamaged(path: string, row: z.ZodTypeAny): Promise<string | null> {
  return keepIfUnreadable(path, everyRow(row));
}

/**
 * atomicWrite for a state file whose current content, if the store cannot read it, is kept first.
 * `readable` judges the parsed file, which is read again for that. A store whose file is too large to
 * parse twice passes the verdict of its own read instead (a boolean), taken under the same lock.
 */
export async function replaceStateFile(
  path: string,
  content: string,
  readable: ((value: unknown) => boolean) | boolean,
  options?: Parameters<typeof atomicWrite>[2],
): Promise<void> {
  if (typeof readable === "function") await keepIfUnreadable(path, readable);
  else if (!readable) await keepDamagedCopy(path);
  await atomicWrite(path, content, options);
}

/**
 * #3798: read a side file's rows through `schema`. A missing file is no rows. A file that is not
 * valid JSON throws StateFileCorruptError naming the case and the file, with a FIXED reason (the raw
 * parser text never reaches the analyst, as in #2783). Valid JSON that is not an array is left to
 * `schema` (lenientRows reads it as []).
 */
export async function readSideRows<T>(
  path: string,
  where: { caseId: string; file: string; consequence: string },
  schema: z.ZodType<T[], z.ZodTypeDef, unknown>,
): Promise<T[]> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new StateFileCorruptError(where.caseId, where.file, where.consequence, "it is not valid JSON");
  }
  return schema.parse(raw);
}
