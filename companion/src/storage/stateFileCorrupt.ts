import { readFile } from "node:fs/promises";
import { getServerLogger } from "../logging/serverLogger.js";

/**
 * A case's `state/<file>.json` exists but does not hold a readable record (#2760): it does not parse,
 * or it parses to something that is not an object. Before this type a bare `SyntaxError` reached the
 * analyst as a raw parser 500 that named neither the case nor the file.
 *
 * Each store decides what a damaged file means. ai-control.json fails CLOSED (AI held off until the
 * analyst rewrites the switch); import-meta.json is derived data and falls back to "no import".
 */
export class StateFileCorruptError extends Error {
  readonly code = "state_file_corrupt";

  constructor(
    readonly caseId: string,
    /** The file name inside the case's state folder — never an absolute path. */
    readonly file: string,
    readonly consequence: string,
    reason: string,
  ) {
    super(`Case "${caseId}": state/${file} is damaged and could not be read (${reason}). ${consequence}`);
    this.name = "StateFileCorruptError";
  }
}

/** What a route hands the dashboard about a damaged state file. */
export interface StateFileCorruptNotice {
  file: string;
  message: string;
}

export function corruptNotice(err: StateFileCorruptError): StateFileCorruptNotice {
  return { file: err.file, message: err.message };
}

/**
 * Parse a state file's text into a plain object, or throw StateFileCorruptError naming the case and
 * the file. `null`, arrays and scalars count as damage: no state record has that shape.
 */
export function parseStateObject(
  text: string,
  caseId: string,
  file: string,
  consequence: string,
): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (err) {
    throw new StateFileCorruptError(caseId, file, consequence, (err as Error).message);
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    const kind = value === null ? "null" : Array.isArray(value) ? "an array" : typeof value;
    throw new StateFileCorruptError(caseId, file, consequence, `expected an object, found ${kind}`);
  }
  return value as Record<string, unknown>;
}

/** Which case and which state file a read is for, and what a damaged copy means for the analyst. */
export interface StateFileWhere {
  caseId: string;
  /** The file name inside the case's state folder — never an absolute path. */
  file: string;
  consequence: string;
}

/**
 * #3872: read and parse a per-case state file. A missing file is `undefined` (the caller keeps its own
 * default). Text that is not valid JSON throws StateFileCorruptError naming the case and the file with
 * a FIXED reason; the raw parser text goes to the server log only, never to the analyst (#2783).
 * Valid JSON of the wrong shape is returned as-is for the caller's own schema to judge.
 */
export async function readStateJson(path: string, where: StateFileWhere): Promise<unknown> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw err;
  }
  try {
    return JSON.parse(text);
  } catch (err) {
    getServerLogger().warn(
      `case "${where.caseId}": state/${where.file} is damaged: ${(err as Error).message}`,
    );
    throw new StateFileCorruptError(where.caseId, where.file, where.consequence, "it is not valid JSON");
  }
}
