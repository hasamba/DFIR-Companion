// The hunt CPU limit a bundle carries: Velociraptor's "CPU Limit Percent" on Create Hunt, sent as the
// hunt() `cpu_limit` argument. Shared by the bundle store (what is saved) and the hunt launcher (what is
// sent), so the two never disagree on what a valid value is.

/** A whole percent in 1..100 (anything over 100 caps), or undefined for no limit / bad input. */
export function normalizeCpuLimitPercent(raw: unknown): number | undefined {
  if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 1) return undefined;
  return Math.min(100, Math.floor(raw));
}
