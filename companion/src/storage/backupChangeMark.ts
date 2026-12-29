/**
 * What a case's state looks like on disk, for "has it changed since the last backup?" (#4351).
 *
 * The mark is the modification time and size of everything a backup copies: the case database, its
 * write-ahead log and the JSON side files. It is stored in each backup's manifest, so the answer
 * survives a restart. Three things keep it honest:
 *
 *  - The write-ahead log counts. A reader can hold off the checkpoint, and then a committed write is
 *    only in the `-wal` file while the database file keeps its old time.
 *  - Opening a database does not change it (openDatabase in caseSqliteWorker.ts writes nothing to a
 *    current file). Otherwise the backup itself, or a restart, would look like a change.
 *  - It is taken BEFORE the copy starts, so a write that lands during the backup counts as a change.
 *
 * It is file metadata, not a commit counter: a write that keeps the size and falls in the same
 * timestamp tick as the mark is noticed at the next write. A checkpoint can also move it without a
 * change, which costs one extra backup.
 */
import { stat } from "node:fs/promises";
import { join } from "node:path";
import { SNAPSHOT_BINARY_STATE_FILES, SNAPSHOT_STATE_FILES } from "../analysis/investigationStateFiles.js";

const [DATABASE_FILE] = SNAPSHOT_BINARY_STATE_FILES;
// Once a database exists these are stale migration sources that a backup of it never reads.
const REPLACED_BY_DATABASE: ReadonlySet<string> = new Set(["investigation.json", "tags.json"]);

/** "name=mtime:size", or undefined for an absent file. Any other stat error is the caller's. */
async function fileMark(stateDir: string, name: string): Promise<string | undefined> {
  try {
    const s = await stat(join(stateDir, name));
    return `${name}=${s.mtimeMs}:${s.size}`;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw err;
  }
}

/** The mark of a case's state folder; undefined when the case has nothing to back up. */
export async function caseStateMark(stateDir: string): Promise<string | undefined> {
  const database = await fileMark(stateDir, DATABASE_FILE);
  const wal = database ? await fileMark(stateDir, `${DATABASE_FILE}-wal`) : undefined;
  const sideFiles = SNAPSHOT_STATE_FILES.filter((name) => !database || !REPLACED_BY_DATABASE.has(name));
  const marks = [
    database,
    // SQLite keeps or removes an empty log depending on who closed last: both mean "nothing pending".
    wal?.endsWith(":0") ? undefined : wal,
    ...(await Promise.all(sideFiles.map((name) => fileMark(stateDir, name)))),
  ].filter((mark) => mark !== undefined);
  return marks.length ? marks.join("|") : undefined;
}
