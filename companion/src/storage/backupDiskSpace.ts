/**
 * Free-space check before a case-database backup (#3696).
 *
 * A backup copies the case database with VACUUM INTO, after a quick_check that reads the whole file.
 * On a multi-GB case with a nearly full disk that spent many minutes reading, then failed with a full
 * disk at the end. This check refuses such a backup at once.
 *
 * The estimate is deliberately conservative: database + WAL + a fixed reserve. VACUUM INTO compacts,
 * so the copy is never bigger than that, but it can be smaller, so a refused backup may in fact have
 * fitted. The message calls the figure an estimate. It is best effort: a probe that fails never blocks
 * a backup, and a real disk-full error during the copy is still cleaned up by the worker.
 */
import { stat, statfs } from "node:fs/promises";
import { dirname } from "node:path";

/** Free space a backup never writes into (1 GiB), kept for case state, logs and the OS. */
export const BACKUP_DISK_HEADROOM_BYTES = 1024 ** 3;

/** Bytes available to this process on the filesystem holding `dir`; undefined when unreadable. */
export type BackupFreeSpaceProbe = (dir: string) => Promise<number | undefined>;

const GB = 1024 ** 3;
const gb = (bytes: number): string => (bytes / GB).toFixed(1);

/** A backup refused because its estimated size does not fit in the free space. */
export class BackupDiskSpaceError extends Error {
  readonly code = "EBACKUPSPACE";
  constructor(
    readonly freeBytes: number,
    readonly neededBytes: number,
  ) {
    super(
      `not enough free disk space for a backup (${gb(freeBytes)} GB free, estimated ${gb(neededBytes)} GB needed)`,
    );
  }
}

/** statfs of `dir`, or of its nearest existing ancestor; undefined when it cannot be read. */
export const backupFreeBytes: BackupFreeSpaceProbe = async (dir) => {
  let at = dir;
  for (;;) {
    try {
      const s = await statfs(at);
      return Number(s.bavail) * Number(s.bsize);
    } catch (e) {
      const parent = dirname(at);
      if ((e as NodeJS.ErrnoException).code !== "ENOENT" || parent === at) return undefined;
      at = parent;
    }
  }
};

async function sizeOrZero(path: string): Promise<number> {
  try {
    return (await stat(path)).size;
  } catch {
    return 0; // absent (no WAL, or a JSON-only case) or vanished meanwhile — counts as nothing
  }
}

/**
 * Throws BackupDiskSpaceError when a copy of the database at `dbPath` would not fit under `backupDir`.
 * Does nothing when the database is absent or the free space cannot be read.
 */
export async function assertBackupFits(
  dbPath: string,
  backupDir: string,
  probe: BackupFreeSpaceProbe = backupFreeBytes,
): Promise<void> {
  const dbBytes = await sizeOrZero(dbPath);
  if (dbBytes === 0) return;
  const free = await probe(backupDir);
  if (free === undefined || !Number.isFinite(free)) return;
  const needed = dbBytes + (await sizeOrZero(dbPath + "-wal")) + BACKUP_DISK_HEADROOM_BYTES;
  if (free < needed) throw new BackupDiskSpaceError(free, needed);
}
