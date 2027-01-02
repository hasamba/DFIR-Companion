/**
 * Per-row reading for the per-case side files that hold a JSON array of analyst rows (comments,
 * finding workflow, notebook, saved hunts, playbook tasks, …), and a copy-aside of a damaged file
 * before the first write replaces it (#3188).
 *
 * `z.array(row).catch([])` turns ONE row the current schema rejects (a hand edit, a sync conflict,
 * a backup from another version) into an empty list, and the next load→modify→save then writes
 * that empty list back: every valid row is gone. `lenientRows` keeps each row that parses and drops
 * only the bad ones; `preserveIfDamaged` keeps the original bytes as `<file>.corrupt-<stamp>`
 * (same naming as the Watson chat store) so a dropped row can still be recovered by hand.
 */
import { copyFile, readFile } from "node:fs/promises";
import { z } from "zod";
import { withCaseWrite } from "./caseIncarnation.js";
import { StateFileCorruptError } from "./stateFileCorrupt.js";

/**
 * Field names that carry a decision or a safety setting. A damaged one is never dropped to its
 * default: the whole row stays out, and the copy holds it, so nothing is reopened, unmasked,
 * unlocked or run that the saved value said otherwise about.
 */
const DECIDES =
  /status|state|lock|closed|mask|exclu|false|verdict|outcome|decision|enabled|disabled|dismiss|approv|suppress|autorun|hidden|archived|pinned|resolved|done|reviewed|remov|label|reason|match|severity|confidence|kind|type/i;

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

/**
 * Copy `path` aside as `<path>.corrupt-<stamp>`, as one admitted case write, so a deleted case's
 * folder is never recreated. Returns the copy's path.
 */
export async function keepDamagedCopy(path: string): Promise<string> {
  const copy = corruptCopyPath(path);
  await withCaseWrite(copy, () => copyFile(path, copy));
  return copy;
}

/** True when `raw` is not an array, or holds a row `row` rejects. */
function isDamaged(raw: unknown, row: z.ZodTypeAny): boolean {
  return !Array.isArray(raw) || raw.some((value) => !row.safeParse(value).success);
}

/**
 * Before a store rewrites `path`: if the file on disk is unparseable JSON, not an array, or holds a
 * row `row` rejects, keep a copy of it aside. A missing file does nothing. Call it inside the
 * store's own lock, right before the write. After that write the file is clean, so only the first
 * write after the damage makes a copy. Returns the copy's path, or null when none was needed.
 */
export async function preserveIfDamaged(path: string, row: z.ZodTypeAny): Promise<string | null> {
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
  return isDamaged(raw, row) ? keepDamagedCopy(path) : null;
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
