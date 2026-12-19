import vm from "node:vm";

/**
 * #3880: keep one Hunt Workbench `matches` regex from blocking the server.
 *
 * Two parts:
 *  - `compileHuntRegex` drops a redundant leading/trailing `.*`. For a boolean `test()` on an
 *    unanchored end it changes no result (`.*` can match zero characters), but a leading `.*` adds a
 *    full power of n to the backtracking cost of the rest of the pattern.
 *  - `testHuntRegex` runs a match on a long field inside a `vm` script with a timeout, so a slow
 *    backtrack is interrupted at the remaining time budget instead of running unbounded on the event
 *    loop. Short fields keep the direct path: the vm watchdog costs ~130 µs per call against ~3 µs.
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

const LEADING_WILDCARD = /^\.\*\??/;
const TRAILING_WILDCARD = /\.\*\??$/;

/** True when the character at `index` is escaped by an odd run of backslashes before it. */
function isEscaped(pattern: string, index: number): boolean {
  let backslashes = 0;
  for (let cursor = index - 1; cursor >= 0 && pattern[cursor] === "\\"; cursor--) backslashes++;
  return backslashes % 2 === 1;
}

function stripRedundantWildcards(pattern: string): string {
  let result = pattern;
  for (let match = LEADING_WILDCARD.exec(result); match; match = LEADING_WILDCARD.exec(result)) {
    result = result.slice(match[0].length);
  }
  for (let match = TRAILING_WILDCARD.exec(result); match; match = TRAILING_WILDCARD.exec(result)) {
    if (isEscaped(result, match.index)) break;
    result = result.slice(0, match.index);
  }
  return result;
}

/**
 * Compiles a hunt regex, minus any redundant leading/trailing `.*`. Only valid for `test()` without
 * the g/y flags (hunt flags are restricted to [imsu]). Falls back to the original pattern if the
 * rewrite does not compile.
 */
export function compileHuntRegex(pattern: string, flags?: string): RegExp {
  const stripped = stripRedundantWildcards(pattern);
  if (stripped !== pattern) {
    try {
      return new RegExp(stripped, flags);
    } catch {
      // Not expected for a pattern that already compiled; keep the analyst's original.
    }
  }
  return new RegExp(pattern, flags);
}

const guardedScript = new vm.Script("re.test(s)");
const guardedContext = vm.createContext({ re: null as RegExp | null, s: "" });

function isVmTimeout(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    (error as { code?: unknown }).code === "ERR_SCRIPT_EXECUTION_TIMEOUT"
  );
}

/**
 * Tests `value` against `regex`. A value longer than HUNT_REGEX_GUARDED_LENGTH runs under a vm
 * timeout of `budgetMs` (at least 1 ms); running out throws HuntRegexTimeoutError.
 */
export function testHuntRegex(regex: RegExp, value: string, budgetMs: number): boolean {
  if (value.length <= HUNT_REGEX_GUARDED_LENGTH) return regex.test(value);
  const timeout = Math.max(1, Math.floor(budgetMs));
  guardedContext.re = regex;
  guardedContext.s = value;
  try {
    return guardedScript.runInContext(guardedContext, { timeout }) === true;
  } catch (error) {
    if (isVmTimeout(error)) throw new HuntRegexTimeoutError(timeout);
    throw error;
  } finally {
    guardedContext.re = null;
    guardedContext.s = "";
  }
}
