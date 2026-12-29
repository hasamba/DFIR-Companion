/**
 * The interval backups of every case (#180, #4351). maintenanceTasks.ts starts it.
 *
 * A backup copies the whole case database on the one SQLite writer thread, so every write waits while
 * it runs. Three rules keep that in the background:
 *
 *  - Only a case that changed since its newest backup is copied (BackupManager.hasChangedSinceBackup).
 *  - A run starts no further copy once copying has taken a tenth of the interval, and the next run waits
 *    until ten times that has passed. A case whose copy takes 18 minutes therefore costs 18 minutes in
 *    every three hours, not in every hour. Checking a case is cheap and is not counted.
 *  - The case that has waited longest goes first, so a slow or failing case never starves the others.
 */
import type { BackupManager } from "../storage/backupManager.js";
import type { CaseStore } from "../storage/caseStore.js";
import { generationOf, runInCaseScope } from "../storage/caseIncarnation.js";
import { CaseKeyedMap } from "../storage/caseKeyedState.js";

/** Backups may take at most one part in this many of the elapsed time. */
const BACKGROUND_SHARE = 10;
/** The longest delay setInterval takes; a longer one would fire at once. */
const MAX_TIMER_MS = 2 ** 31 - 1;

export interface ScheduledBackupDeps {
  store: CaseStore;
  backupManager: BackupManager;
  log: (line: string) => void;
  /** Clock in ms; a test passes its own. */
  now?: () => number;
}

type ListedCase = Awaited<ReturnType<CaseStore["listCases"]>>[number];

/** Returns the function a timer calls. It never rejects, and a call during a run does nothing. */
export function createScheduledBackupRunner({
  store,
  backupManager,
  log,
  now = Date.now,
}: ScheduledBackupDeps): () => Promise<void> {
  const { intervalMs, maxBytes } = backupManager.config;
  const lastAttempt = new CaseKeyedMap<number>(() => store.casesRoot); // #1866
  let attempts = 0;
  let running = false;
  let notBefore = -Infinity;
  let copyMs = 0; // in this run

  const fail = (caseId: string, err: unknown): void =>
    log(
      `[backup] scheduled backup for ${caseId} failed: ${err instanceof Error ? err.message : String(err)}`,
    );

  async function backUpIfChanged(c: ListedCase): Promise<void> {
    try {
      // #1855: the backup is work of the incarnation just listed — refused if it is gone.
      const work = async (): Promise<void> => {
        if (!(await backupManager.hasChangedSinceBackup(c.caseId))) return;
        lastAttempt.set(c.caseId, ++attempts);
        const startedAt = now();
        const { prune } = await backupManager
          .createBackup(c.caseId, "scheduled")
          .finally(() => (copyMs += now() - startedAt));
        // The byte cap holds everything it is allowed to delete; when the survivors are all exempt
        // (newest backup, newest pre-synthesis) it cannot be met. Say so rather than silently
        // overrunning — deleting the last recovery point would be the worse bug (#295).
        if (prune.overBudget) {
          log(
            `[backup] ${c.caseId} is over the ${maxBytes}-byte budget ` +
              `(${prune.totalBytes} bytes in backups that cannot be pruned further)`,
          );
        }
      };
      await runInCaseScope(store.casesRoot, c.caseId, work, generationOf(c));
    } catch (err) {
      fail(c.caseId, err);
    }
  }

  return async () => {
    if (running || now() < notBefore) return;
    running = true;
    copyMs = 0;
    const startedAt = now();
    try {
      const listed = await store.listCases();
      const waited = (c: ListedCase): number => lastAttempt.get(c.caseId) ?? 0;
      for (const c of [...listed].sort((a, b) => waited(a) - waited(b))) {
        if (copyMs >= intervalMs / BACKGROUND_SHARE) break;
        await backUpIfChanged(c);
      }
    } catch (err) {
      log(`[backup] scheduled backups could not list the cases: ${(err as Error).message}`);
    } finally {
      notBefore = startedAt + copyMs * BACKGROUND_SHARE;
      running = false;
    }
  };
}

/** Arms the timer (DFIR_STATE_BACKUP_INTERVAL_MS; 0 = off). It never keeps the process alive. */
export function startScheduledBackups(deps: ScheduledBackupDeps): void {
  const { intervalMs, retain, maxBytes } = deps.backupManager.config;
  if (!(intervalMs > 0)) return; // a mistyped interval is NaN: off, not a timer that never rests
  const run = createScheduledBackupRunner(deps);
  setInterval(() => void run(), Math.min(intervalMs, MAX_TIMER_MS)).unref();
  deps.log(
    `[backup] automatic backups of changed cases every ${intervalMs / 1000}s (retain ${retain}` +
      `${maxBytes > 0 ? `, max ${maxBytes} bytes per case` : ", no byte cap"})`,
  );
}
