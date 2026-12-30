import { DEFAULT_SUPER_MAX } from "./superTimelineStore.js";

// How many rows a case's super-timeline keeps: DFIR_SUPERTIMELINE_MAX, read in one place (#4384).
//
// 0 means "keep every row". That must never reach the store as a cap of zero, which would evict every
// unprotected row, so it becomes a number no case can fill. Not Infinity: the store's worker reads a
// non-finite cap as the default. An EMPTY value is the default, not 0 — Number("") is 0, and clearing
// the Settings field must not remove the limit. Neither may a negative or fractional value become a
// cap of zero.

/** The cap that evicts nothing. */
export const SUPER_CAP_UNLIMITED = Number.MAX_SAFE_INTEGER;

export function superTimelineCap(env: NodeJS.ProcessEnv = process.env): number {
  const raw = env.DFIR_SUPERTIMELINE_MAX?.trim();
  if (!raw) return DEFAULT_SUPER_MAX;
  const n = Number(raw);
  if (n === 0) return SUPER_CAP_UNLIMITED;
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : DEFAULT_SUPER_MAX;
}

export const isSuperCapUnlimited = (cap: number): boolean => cap >= SUPER_CAP_UNLIMITED;
