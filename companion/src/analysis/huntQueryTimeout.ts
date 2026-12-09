/**
 * Hunt Workbench query time budget (#3457).
 *
 * The budget is checked between storage pages, so it is a cooperative limit, not a hard deadline:
 * a page read already in flight finishes first. On a large case a text search with no indexed
 * condition can run out of it, so the limit is configurable (DFIR_HUNT_QUERY_TIMEOUT_MS, read once
 * at startup) and the error tells the analyst how to make the query cheaper.
 */

export const HUNT_QUERY_TIMEOUT_ENV = "DFIR_HUNT_QUERY_TIMEOUT_MS";
export const DEFAULT_HUNT_QUERY_TIMEOUT_MS = 5_000;
// Below one second every Workbench query would fail; such a value is treated as a typo.
export const MIN_HUNT_QUERY_TIMEOUT_MS = 1_000;
// A request this long already holds a case worker; past a minute the query needs narrowing.
export const MAX_HUNT_QUERY_TIMEOUT_MS = 60_000;

/**
 * Parse the setting. Only a plain whole number of milliseconds counts: blank, non-numeric,
 * fractional, or below-minimum values fall back to the default; values above the cap are clamped.
 */
export function resolveHuntQueryTimeoutMs(raw: string | undefined): number {
  const text = String(raw ?? "").trim();
  if (!/^\d+$/.test(text)) return DEFAULT_HUNT_QUERY_TIMEOUT_MS;
  const value = Number(text);
  if (!Number.isSafeInteger(value) || value < MIN_HUNT_QUERY_TIMEOUT_MS) {
    return DEFAULT_HUNT_QUERY_TIMEOUT_MS;
  }
  return Math.min(value, MAX_HUNT_QUERY_TIMEOUT_MS);
}

/**
 * How to make a too-broad query cheap: the indexed conditions whose storage pushdown matches the
 * evaluator exactly. host.name and event.source are indexed too, but their pushdown can miss rows
 * the evaluator would match (a canonical-only host, a secondary source), so they are not suggested
 * until that is fixed (see the follow-up issue filed from #3457).
 */
export const HUNT_QUERY_NARROWING_HINT =
  "Narrow the query with an indexed condition joined by AND: a timestamp range, severity= or " +
  "mitre.technique=. Put an OR search in parentheses first and the condition before any | stage, " +
  'e.g. (description contains "x" OR message contains "x") AND timestamp >= "2026-01-01T00:00:00Z". ' +
  'To find an IP, hash or domain anywhere in an event, use ioc = "<value>" instead of contains.';

export const HUNT_QUERY_TIMEOUT_HINT =
  `${HUNT_QUERY_NARROWING_HINT} Or raise the Hunt Workbench time limit in Settings ` +
  `(${HUNT_QUERY_TIMEOUT_ENV}, up to ${MAX_HUNT_QUERY_TIMEOUT_MS} ms; restart to apply).`;
