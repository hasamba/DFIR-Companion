/**
 * The pre-synthesis backup (#180) and what happens when it cannot be made (#3696).
 *
 * The backup stays best effort — a synthesis is never refused for want of one — but it is no longer
 * silent. A failure is logged, written to the case activity log, and returned so the route can say it
 * on the AI status line and in its response.
 */
import { logActivity } from "../analysis/activityLog.js";
import type { RouteContext } from "./context.js";

/** The AI status detail while the backup runs. */
export const PRE_SYNTH_BACKUP_DETAIL = "backing up the case before synthesis";

/**
 * DFIR_STATE_BACKUP_BEFORE_SYNTH: on unless explicitly turned off, so a typo never costs the rollback
 * point. Read from process.env on each run, so a Settings save is live (LIVE_FROM_ENV_PREFIXES).
 */
export function preSynthesisBackupEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  const value = (env.DFIR_STATE_BACKUP_BEFORE_SYNTH ?? "").trim().toLowerCase();
  return !["off", "0", "false", "no"].includes(value);
}

/** Runs the backup; returns why it was not made, or undefined when it was (or no manager is wired). */
export async function preSynthesisBackup(ctx: RouteContext, caseId: string): Promise<string | undefined> {
  const { options } = ctx;
  if (!options.backupManager) return undefined;
  try {
    await options.backupManager.createBackup(caseId, "pre-synthesis");
    return undefined;
  } catch (err) {
    const reason = err instanceof Error && err.message ? err.message : String(err);
    ctx.serverLogger.info(`[backup] pre-synthesis backup for ${caseId} skipped: ${reason}`);
    void logActivity(options.activityLogStore, options.onActivity, caseId, {
      category: "ai",
      action: "synthesis-backup-skipped",
      detail: `pre-synthesis backup skipped — ${reason}`,
    });
    return reason;
  }
}
