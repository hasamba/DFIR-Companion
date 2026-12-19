import vm from "node:vm";

/**
 * #3880 / #3903: keep one analyst- or rule-pack-authored regex from blocking the server while it
 * runs against long, adversary-controlled event text (Hunt Workbench, tagger rules, Sigma).
 *
 *  - `compileGuardedRegex` drops a redundant leading/trailing `.*`. For a boolean `test()` on an
 *    unanchored end it changes no result (`.*` can match zero characters), but a leading `.*` adds a
 *    full power of n to the backtracking cost of the rest of the pattern.
 *  - `runRegexWithTimeout` runs one match inside a `vm` script with a timeout, so a slow backtrack is
 *    interrupted instead of running unbounded on the event loop.
 *  - `createGuardedRegex` decides per value whether the vm path is needed. The vm watchdog costs
 *    ~130 µs per call against ~3 µs direct, and the import-time tagger / Sigma passes run thousands
 *    of tests per event, so only a long value against a pattern that can backtrack takes it.
 */

/** Values longer than this run under the vm timeout when the pattern holds 2+ unbounded repeats. */
export const GUARDED_REGEX_LENGTH = 2_000;
/** A single-repeat pattern is at worst quadratic: guard it only past this length. */
export const GUARDED_SINGLE_REPEAT_LENGTH = 4_096;
/** Time budget for one guarded test (tagger condition / Sigma value). */
export const GUARDED_REGEX_BUDGET_MS = 50;
/** A rule whose regex timed out this many times is skipped for the rest of the pass. */
export const GUARDED_REGEX_MAX_TIMEOUTS = 3;
/**
 * Long values a struck-out regex answers "timed out" without running before it is tried again.
 * A compiled Sigma rule lives as long as its cached rule set, so a skip must never be permanent:
 * planting three long rows must not blind a rule for the life of the process.
 */
export const GUARDED_REGEX_RETRY_AFTER = 1_000;

/** Thrown when a guarded regex test ran out of its time budget. */
export class RegexTimeoutError extends Error {
  constructor(readonly budgetMs: number) {
    super(`regex test exceeded its ${budgetMs} ms budget`);
    this.name = "RegexTimeoutError";
  }
}

export function isRegexTimeout(error: unknown): error is RegexTimeoutError {
  return error instanceof RegexTimeoutError;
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
 * Compiles a regex for boolean `test()`, minus any redundant leading/trailing `.*`. The rewrite is
 * skipped when the flags hold g or y (lastIndex makes the position matter). Falls back to the
 * original pattern if the rewrite does not compile; an invalid original throws as `new RegExp` does.
 */
export function compileGuardedRegex(pattern: string, flags?: string): RegExp {
  const stripped = /[gy]/.test(flags ?? "") ? pattern : stripRedundantWildcards(pattern);
  if (stripped !== pattern) {
    try {
      return new RegExp(stripped, flags);
    } catch {
      // Not expected for a pattern that already compiled; keep the author's original.
    }
  }
  return new RegExp(pattern, flags);
}

/**
 * Unbounded repeats (`*`, `+`, `{n,}`) in a regex source, outside escapes and character classes.
 * Errs high: a `{` that is not a quantifier still counts when followed by `digits,}`.
 */
export function countUnboundedRepeats(source: string): number {
  let count = 0;
  let inClass = false;
  for (let i = 0; i < source.length; i++) {
    const ch = source[i];
    if (ch === "\\") {
      i++;
      continue;
    }
    if (inClass) {
      if (ch === "]") inClass = false;
      continue;
    }
    if (ch === "[") inClass = true;
    else if (ch === "*" || ch === "+") count++;
    else if (ch === "{" && /^\{\d+,\}/.test(source.slice(i, i + 12))) count++;
  }
  return count;
}

const guardedScript = new vm.Script("re.lastIndex = 0, re.test(s)");
const guardedContext = vm.createContext({ re: null as RegExp | null, s: "" });

function isVmTimeout(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    (error as { code?: unknown }).code === "ERR_SCRIPT_EXECUTION_TIMEOUT"
  );
}

/** Tests `value` against `regex` under a vm timeout (at least 1 ms); running out throws RegexTimeoutError. */
export function runRegexWithTimeout(regex: RegExp, value: string, budgetMs: number): boolean {
  const timeout = Math.max(1, Math.floor(budgetMs));
  guardedContext.re = regex;
  guardedContext.s = value;
  try {
    return guardedScript.runInContext(guardedContext, { timeout }) === true;
  } catch (error) {
    if (isVmTimeout(error)) throw new RegexTimeoutError(timeout);
    throw error;
  } finally {
    guardedContext.re = null;
    guardedContext.s = "";
  }
}

/** A compiled regex whose `test` is bounded in time on long values; a timeout throws RegexTimeoutError. */
export interface GuardedRegex {
  readonly regex: RegExp;
  test(value: string): boolean;
}

/** Timeouts shared by every regex of one compiled rule (a Sigma rule has no "pass", #3903). */
export interface RegexStrikes {
  count: number;
  /** Long values answered without running since the count reached the limit. */
  skipped?: number;
}

export const newRegexStrikes = (): RegexStrikes => ({ count: 0, skipped: 0 });

/** True when a struck-out regex should answer without running; resets after RETRY_AFTER skips. */
function struckOut(strikes: RegexStrikes): boolean {
  if (strikes.count < GUARDED_REGEX_MAX_TIMEOUTS) return false;
  strikes.skipped = (strikes.skipped ?? 0) + 1;
  if (strikes.skipped <= GUARDED_REGEX_RETRY_AFTER) return true;
  strikes.count = 0;
  strikes.skipped = 0;
  return false;
}

export interface GuardedRegexOptions {
  budgetMs?: number;
  /**
   * When set, each timeout adds one; at GUARDED_REGEX_MAX_TIMEOUTS a value that would take the vm
   * path throws RegexTimeoutError at once instead of running, for the next GUARDED_REGEX_RETRY_AFTER
   * such values; then the count starts over. Short values always run.
   */
  strikes?: RegexStrikes;
}

/** Compile `pattern` once; throws only when it is not a valid regex. */
export function createGuardedRegex(
  pattern: string,
  flags?: string,
  options: GuardedRegexOptions = {},
): GuardedRegex {
  const { budgetMs = GUARDED_REGEX_BUDGET_MS, strikes } = options;
  const regex = compileGuardedRegex(pattern, flags);
  const repeats = countUnboundedRepeats(regex.source);
  const guardAbove =
    repeats >= 2 ? GUARDED_REGEX_LENGTH : repeats === 1 ? GUARDED_SINGLE_REPEAT_LENGTH : Infinity;
  return {
    regex,
    test(value) {
      if (value.length <= guardAbove) {
        regex.lastIndex = 0;
        return regex.test(value);
      }
      if (strikes && struckOut(strikes)) throw new RegexTimeoutError(0);
      try {
        return runRegexWithTimeout(regex, value, budgetMs);
      } catch (error) {
        if (strikes && isRegexTimeout(error)) strikes.count++;
        throw error;
      }
    },
  };
}

/** Per-pass bookkeeping: how often each rule's regex timed out, and whether it is now skipped. */
export interface RegexTimeoutTracker {
  skipped(key: string): boolean;
  record(key: string): void;
  counts(): ReadonlyMap<string, number>;
}

export function createRegexTimeoutTracker(max: number = GUARDED_REGEX_MAX_TIMEOUTS): RegexTimeoutTracker {
  const byKey = new Map<string, number>();
  return {
    skipped: (key) => (byKey.get(key) ?? 0) >= max,
    record: (key) => {
      byKey.set(key, (byKey.get(key) ?? 0) + 1);
    },
    counts: () => new Map(byKey),
  };
}
