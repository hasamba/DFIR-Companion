/**
 * How much the drop folder may write to disk for one decompression or extraction (#3673): the
 * free space on the filesystem that receives the write, minus a reserve kept for everything else on
 * that disk (case state, logs, the sweep itself). A gzip bomb or an oversized hunt member is then
 * refused before it fills the evidence disk, not after.
 *
 * Best effort, by design: the reading is taken once before the write, so another writer can still
 * use the space meanwhile, and a filesystem whose free space cannot be read (an exotic mount) falls
 * back to the fixed size bounds alone — a failed probe never blocks an import. A real ENOSPC during
 * the write is still caught and cleaned up by the caller.
 */
import { statfs } from "node:fs/promises";
import { dirname } from "node:path";
import { logLine } from "../logging/serverLogger.js";

/** Free space the drop folder never writes into (1 GiB). */
export const DROP_DISK_HEADROOM_BYTES = 1024 ** 3;

/** Bytes available to this process on the filesystem holding `dir`; undefined when unreadable. */
export type FreeSpaceProbe = (dir: string) => Promise<number | undefined>;

/** A write refused (or stopped) because it would eat into the disk's reserve. */
export class DiskBudgetError extends Error {
  constructor(readonly freeBytes: number) {
    super("not enough free disk space");
  }
}

/**
 * statfs of `dir`, or of its nearest existing ancestor when `dir` is not created yet (the staging
 * folder before its first use): the write lands on that filesystem either way.
 */
export const statfsFree: FreeSpaceProbe = async (dir) => {
  let at = dir;
  for (;;) {
    try {
      const s = await statfs(at);
      return Number(s.bavail) * Number(s.bsize);
    } catch (e) {
      const parent = dirname(at);
      if ((e as NodeJS.ErrnoException).code !== "ENOENT" || parent === at) {
        logLine(`[drop] free-space check failed for ${dir}: ${(e as Error).message}; size bounds only`);
        return undefined;
      }
      at = parent;
    }
  }
};

/** What may still be written under `dir`: free space minus the reserve (≤ 0 = nothing); undefined when unknown. */
export async function dropDiskBudget(
  dir: string,
  probe: FreeSpaceProbe = statfsFree,
): Promise<{ free: number; budget: number } | undefined> {
  const free = await probe(dir);
  if (free === undefined || !Number.isFinite(free)) return undefined;
  return { free, budget: free - DROP_DISK_HEADROOM_BYTES };
}

/** Throws DiskBudgetError when writing `needBytes` under `dir` would cut into the reserve. */
export async function assertDiskRoom(
  dir: string,
  needBytes: number,
  probe: FreeSpaceProbe = statfsFree,
): Promise<void> {
  const room = await dropDiskBudget(dir, probe);
  if (room && needBytes > room.budget) throw new DiskBudgetError(room.free);
}

function gb(bytes: number): string {
  return `${+(Math.max(0, bytes) / 1024 ** 3).toFixed(1)} GB`;
}

/**
 * The analyst-facing reason for a write refused for disk space: what could not be done, how much is
 * free (`free` undefined = the disk filled up mid-write), and `next` — what the analyst does now.
 */
export function diskRoomReason(free: number | undefined, action: string, next: string): string {
  const now = free === undefined ? "the disk filled up while writing" : `${gb(free)} free`;
  return `not enough free disk space to ${action} (${now}; the drop folder keeps ${gb(DROP_DISK_HEADROOM_BYTES)} free for the case) — ${next}`;
}

/** True for the errors a full disk or an exhausted quota raises. */
export function isDiskFullError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException)?.code;
  return code === "ENOSPC" || code === "EDQUOT";
}
