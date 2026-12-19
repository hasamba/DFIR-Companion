import { compileGuardedRegex, isRegexTimeout, runRegexWithTimeout } from "./guardedRegex.js";

/**
 * #3880: keep one Hunt Workbench `matches` regex from blocking the server. The machinery lives in
 * guardedRegex.ts (shared with the tagger and Sigma since #3903); this file keeps the hunt contract:
 *  - `compileHuntRegex` drops a redundant leading/trailing `.*` (hunt flags are restricted to [imsu]).
 *  - `testHuntRegex` runs EVERY field longer than HUNT_REGEX_GUARDED_LENGTH under a vm timeout of the
 *    query's remaining budget. Short fields keep the direct path.
 */

/** Fields longer than this run under the interruptible vm path. */
export const HUNT_REGEX_GUARDED_LENGTH = 2_000;

/** Thrown when a guarded regex test ran out of its time budget. */
export class HuntRegexTimeoutError extends Error {
  readonly name = "HuntRegexTimeoutError";

  constructor(readonly budgetMs: number) {
    super(`Hunt regex test exceeded its ${budgetMs} ms budget`);
  }
}

/** Compiles a hunt regex, minus any redundant leading/trailing `.*`. */
export function compileHuntRegex(pattern: string, flags?: string): RegExp {
  return compileGuardedRegex(pattern, flags);
}

/**
 * Tests `value` against `regex`. A value longer than HUNT_REGEX_GUARDED_LENGTH runs under a vm
 * timeout of `budgetMs` (at least 1 ms); running out throws HuntRegexTimeoutError.
 */
export function testHuntRegex(regex: RegExp, value: string, budgetMs: number): boolean {
  if (value.length <= HUNT_REGEX_GUARDED_LENGTH) return regex.test(value);
  try {
    return runRegexWithTimeout(regex, value, budgetMs);
  } catch (error) {
    if (isRegexTimeout(error)) throw new HuntRegexTimeoutError(error.budgetMs);
    throw error;
  }
}
