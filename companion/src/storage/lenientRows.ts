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
import { copyFile, open, readFile } from "node:fs/promises";
import { z } from "zod";
import { atomicWrite } from "./atomicWrite.js";
import { withCaseWrite } from "./caseIncarnation.js";
import { StateFileCorruptError } from "./stateFileCorrupt.js";

/** An array schema that keeps every row `row` accepts and drops the rest. A non-array reads as []. */
export function lenientRows<T extends z.ZodTypeAny>(row: T) {
  return z
    .array(z.unknown())
    .catch([])
    .transform((rows) =>
      rows.flatMap((value): z.output<T>[] => {
        const parsed = row.safeParse(value);
        return parsed.success ? [parsed.data] : [];
      }),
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

/** A JSON value that is an object, not null and not an array. */
export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** True when `raw` is not an array, or holds a row `row` rejects. */
function isDamaged(raw: unknown, row: z.ZodTypeAny): boolean {
  return !Array.isArray(raw) || raw.some((value) => !row.safeParse(value).success);
}

/**
 * Copy `path` aside when its text is not JSON, or `readable` rejects the value. A missing file does
 * nothing; any other read error is thrown, so the caller never writes over a file it could not read.
 * Returns the copy's path, or null when none was needed.
 */
export async function keepIfUnreadable(
  path: string,
  readable: (value: unknown) => boolean,
): Promise<string | null> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw err;
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return keepDamagedCopy(path);
  }
  return readable(raw) ? null : keepDamagedCopy(path);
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
  return keepIfUnreadable(path, (raw) => !isDamaged(raw, row));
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
