/**
 * The two settings of the temporary-artifact cleanup (#3334).
 *
 *   DFIR_VELO_TEMP_ARTIFACT_AUTO_CLEANUP    0/1, default 0. 1 = a daily sweep applies the cleanup rules
 *                                           to every server set. Read at startup.
 *   DFIR_VELO_TEMP_ARTIFACT_RETENTION_DAYS  default 7, clamped to 1..365. How long after the last launch
 *                                           (and after a hunt's expiry) an artifact is kept.
 */
export const DEFAULT_RETENTION_DAYS = 7;
const MIN_RETENTION_DAYS = 1;
const MAX_RETENTION_DAYS = 365;

export function autoCleanupEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return String(env.DFIR_VELO_TEMP_ARTIFACT_AUTO_CLEANUP ?? "").trim() === "1";
}

export function retentionDays(env: NodeJS.ProcessEnv = process.env): number {
  const raw = String(env.DFIR_VELO_TEMP_ARTIFACT_RETENTION_DAYS ?? "").trim();
  const n = raw === "" ? NaN : Number(raw);
  if (!Number.isFinite(n)) return DEFAULT_RETENTION_DAYS;
  return Math.min(MAX_RETENTION_DAYS, Math.max(MIN_RETENTION_DAYS, Math.floor(n)));
}
