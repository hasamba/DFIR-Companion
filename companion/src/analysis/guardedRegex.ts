import vm from "node:vm";

/**
 * #3880 / #3903: keep one analyst- or rule-pack-authored regex from blocking the server while it
 * runs against long, adversary-controlled event text (Hunt Workbench, tagger rules, Sigma).
 *
 *  - `compileGuardedRegex` drops a redundant leading/trailing `.*` and shortens a leading/trailing
 *    `.+` to one `.`. For a boolean `test()` on an unanchored end neither changes a result (`.*` can
 *    match zero characters; `.+X` matches exactly where `.X` does), but a leading open-ended `.`
 *    adds a full power of n to the backtracking cost of the rest of the pattern.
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
/** Time budget for one guarded test of a pattern with 2+ unbounded repeats (tagger / Sigma). */
export const GUARDED_REGEX_BUDGET_MS = 50;
/**
 * Time budget for a pattern with ONE unbounded repeat: at worst quadratic, so a realistic long
 * value must never run out of it, or grading depends on machine load. Measured on an 8-core Linux
 * machine: the slowest bundled tagger rule takes ~28 ms on a 16 KB encoded ScriptBlock (~5x
 * headroom), while the pathological `a.*b` takes ~260 ms on 16 KB (the tagger's field cap) and must
 * still time out, or a rule that never strikes out costs that on every long event of a pass.
 */
export const GUARDED_SINGLE_REPEAT_BUDGET_MS = 150;
/**
 * Time budget for a regex from a rule that SHIPS with the product (#3914): the bundled tags.yaml, a
 * GitHub-verified rule pack, the bundled or a GitHub-downloaded Sigma release, the bundled Suzaku
 * rules. The tight budgets above protect the server from analyst-written patterns; a vetted shipped
 * rule must never lose a grade because the machine is slow. Measured on an 8-core Linux machine:
 * the slowest shipped regex takes ~21 ms on a 16 KB value (win_av_product_discovery; the
 * win_ads_stream_exec rule that timed out on a Windows CI runner takes ~16 ms), so this leaves ~70x
 * headroom. Still a bound: a pathological shipped rule strikes out after GUARDED_REGEX_MAX_TIMEOUTS
 * timeouts (~4.5 s) and then skips its long values like any other rule.
 */
export const GUARDED_SHIPPED_BUDGET_MS = 1_500;
/** A rule whose regex timed out this many times skips its LONG values for the rest of the pass. */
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
const LEADING_ONE_OR_MORE = /^\.\+\??/;
const TRAILING_ONE_OR_MORE = /\.\+\??$/;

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
  // `.+X` / `X.+` → `.X` / `X.`: one character is all an unanchored test needs from them.
  const lead = LEADING_ONE_OR_MORE.exec(result);
  if (lead) result = `.${result.slice(lead[0].length)}`;
  const trail = TRAILING_ONE_OR_MORE.exec(result);
  if (trail && trail.index > 0 && !isEscaped(result, trail.index))
    result = `${result.slice(0, trail.index)}.`;
  return result;
}

/**
 * Compiles a regex for boolean `test()`, minus any redundant leading/trailing `.*` / `.+`. The rewrite is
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

export interface GuardedTestOptions {
  /**
   * Answer a value that would take the time-boxed path by throwing RegexTimeoutError at once,
   * without running it — for a rule that already struck out this pass. A short value still runs.
   */
  skipLong?: boolean;
}

/** A compiled regex whose `test` is bounded in time on long values; a timeout throws RegexTimeoutError. */
export interface GuardedRegex {
  readonly regex: RegExp;
  /** The time budget a long value runs under. */
  readonly budgetMs: number;
  test(value: string, options?: GuardedTestOptions): boolean;
}

/** Timeouts shared by every regex of one compiled rule (a Sigma rule has no "pass", #3903). */
export interface RegexStrikes {
  count: number;
  /** Long values answered without running since the count reached the limit. */
  skipped?: number;
  /** Every value left undecided, timed out or skipped, since the rule was compiled (never reset). */
  undecided?: number;
}

export const newRegexStrikes = (): RegexStrikes => ({ count: 0, skipped: 0, undecided: 0 });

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
  /** An explicit budget; wins over `shipped`. */
  budgetMs?: number;
  /** The pattern ships with the product (#3914): GUARDED_SHIPPED_BUDGET_MS instead of the tight budget. */
  shipped?: boolean;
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
  const { strikes } = options;
  const regex = compileGuardedRegex(pattern, flags);
  const repeats = countUnboundedRepeats(regex.source);
  const guardAbove =
    repeats >= 2 ? GUARDED_REGEX_LENGTH : repeats === 1 ? GUARDED_SINGLE_REPEAT_LENGTH : Infinity;
  const tight = repeats >= 2 ? GUARDED_REGEX_BUDGET_MS : GUARDED_SINGLE_REPEAT_BUDGET_MS;
  const budgetMs = options.budgetMs ?? (options.shipped ? GUARDED_SHIPPED_BUDGET_MS : tight);
  const undecided = (): RegexTimeoutError => {
    if (strikes) strikes.undecided = (strikes.undecided ?? 0) + 1;
    return new RegexTimeoutError(0);
  };
  return {
    regex,
    budgetMs,
    test(value, testOptions) {
      if (value.length <= guardAbove) {
        regex.lastIndex = 0;
        return regex.test(value);
      }
      if (testOptions?.skipLong || (strikes && struckOut(strikes))) throw undecided();
      try {
        return runRegexWithTimeout(regex, value, budgetMs);
      } catch (error) {
        if (strikes && isRegexTimeout(error)) {
          strikes.count++;
          strikes.undecided = (strikes.undecided ?? 0) + 1;
        }
        throw error;
      }
    },
  };
}

/**
 * Per-pass bookkeeping (#3903): how many events each rule could not grade because its regex ran out
 * of time, and whether it has struck out. A struck-out rule skips only its LONG values for the rest
 * of the pass (GuardedTestOptions.skipLong); a short value is always evaluated.
 */
export interface RegexTimeoutTracker {
  /** True once `max` real timeouts were recorded for `key`. */
  struckOut(key: string): boolean;
  /** One event left ungraded; `skipped` says it was skipped (struck out), not a real timeout. */
  record(key: string, skipped: boolean): void;
  /** Events left ungraded per key, timed out or skipped. */
  counts(): ReadonlyMap<string, number>;
}

export function createRegexTimeoutTracker(max: number = GUARDED_REGEX_MAX_TIMEOUTS): RegexTimeoutTracker {
  const strikes = new Map<string, number>();
  const ungraded = new Map<string, number>();
  return {
    struckOut: (key) => (strikes.get(key) ?? 0) >= max,
    record: (key, skipped) => {
      ungraded.set(key, (ungraded.get(key) ?? 0) + 1);
      if (!skipped) strikes.set(key, (strikes.get(key) ?? 0) + 1);
    },
    counts: () => new Map(ungraded),
  };
}
