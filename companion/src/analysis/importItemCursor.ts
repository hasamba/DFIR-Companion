import { createHash } from "node:crypto";
import { z } from "zod";

/**
 * Where an interrupted AI-triaged import (CSV rows / log patterns, unified Import button) stopped,
 * saved in the job checkpoint's `cursor` field (#3293).
 *
 * The old checkpoint saved only a batch NUMBER. Batch boundaries depend on the token budget, and the
 * budget depends on the prompt, the state summary and the DFIR_AI_* limits, so the same batch number
 * pointed at different rows on resume: rows were repeated or never sent to the AI. The cursor saves
 * the ITEM offset instead, plus a fingerprint of the whole item list so a resume against a list that
 * changed (a parser or log-aggregation change) is refused rather than guessed.
 *
 * `itemsDone: 0` with no fingerprint is the marker the job writes before its first batch: it tells a
 * resume "new-style job, nothing committed yet", so a crash before the first checkpoint restarts at
 * item 0 instead of falling into the legacy batch-number path.
 *
 * Key names avoid the job ledger's credential-key filter (no "token"/"secret"/"key").
 */
export const IMPORT_ITEM_CURSOR_FORMAT = "import-items-v1";

export const importItemCursorSchema = z
  .object({
    format: z.literal(IMPORT_ITEM_CURSOR_FORMAT),
    batchesDone: z.number().int().nonnegative(),
    itemsDone: z.number().int().nonnegative(),
    itemsTotal: z.number().int().nonnegative().optional(),
    itemsHash: z
      .string()
      .regex(/^[0-9a-f]{64}$/)
      .optional(),
  })
  .refine((c) => c.itemsDone === 0 || (c.itemsTotal !== undefined && c.itemsHash !== undefined), {
    message: "a cursor past item 0 needs the item count and fingerprint",
  });

export type ImportItemCursor = z.infer<typeof importItemCursorSchema>;

/** The marker written before the first batch: a new-style job with nothing committed. */
export const IMPORT_ITEM_CURSOR_START: ImportItemCursor = {
  format: IMPORT_ITEM_CURSOR_FORMAT,
  batchesDone: 0,
  itemsDone: 0,
};

export const IMPORT_CURSOR_MISMATCH =
  "the saved import checkpoint no longer matches this file's rows/patterns (the parser or log " +
  "aggregation changed since it was saved); resuming could repeat or skip evidence — start a new import";

/** True when a stored checkpoint cursor claims to be one of these (valid or not). */
export function looksLikeImportItemCursor(value: unknown): boolean {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as Record<string, unknown>).format === IMPORT_ITEM_CURSOR_FORMAT
  );
}

/** A SHA-256 over the item list, each item rendered by `render` — stores no row content. */
export function fingerprintItems<T>(items: readonly T[], render: (item: T) => string): string {
  const hash = createHash("sha256");
  for (const item of items) hash.update(render(item)).update("\u0000");
  return hash.digest("hex");
}

/**
 * The item offset to resume at, or a thrown error when the cursor does not describe this item list.
 * A marker (itemsDone 0, no fingerprint) always matches: nothing was committed under it.
 */
export function resumeOffset(cursor: ImportItemCursor, itemsTotal: number, itemsHash: string): number {
  if (cursor.itemsDone === 0) return 0;
  if (cursor.itemsTotal !== itemsTotal || cursor.itemsHash !== itemsHash || cursor.itemsDone > itemsTotal) {
    throw new Error(IMPORT_CURSOR_MISMATCH);
  }
  return cursor.itemsDone;
}

/**
 * The cursor a saved checkpoint holds, or undefined for a job saved before #3293 (legacy
 * batch-number resume). A cursor that claims this format but does not parse is refused, never
 * downgraded to the legacy path.
 */
export function storedImportItemCursor(value: unknown): ImportItemCursor | undefined {
  if (!looksLikeImportItemCursor(value)) return undefined;
  const parsed = importItemCursorSchema.safeParse(value);
  if (!parsed.success) throw new Error(IMPORT_CURSOR_MISMATCH);
  return parsed.data;
}
