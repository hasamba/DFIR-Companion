// Row-level evaluation of a Hunt query: values, the filter test and the run limits. Split out of
// huntQueryExecutor.ts so the plain and ordered (#4387) hunts share one evaluator.
import { readHuntField, resolveHuntField } from "./huntQueryFields.js";
import { compileHuntRegex, HuntRegexTimeoutError, testHuntRegex } from "./huntRegexGuard.js";
import { HUNT_QUERY_TIMEOUT_HINT } from "./huntQueryTimeout.js";
import { iocLinkMatches, type HuntIocLinks } from "./huntIocLinks.js";
import type { HuntExpression, HuntParameters, HuntPredicate, HuntValue } from "./huntQueryTypes.js";
import type { ForensicEvent } from "./stateTypes.js";

// No row limit (#4384): a hunt reads every kept row, and the time limit is what stops a slow one.
export interface HuntExecutionLimits {
  maxDurationMs: number;
  maxGroups: number;
  maxMaterializedRows: number;
  scanPageSize: number;
  /** #4387: most matching rows an ordered hunt holds. */
  maxSequenceCandidates: number;
}

export interface EvaluationContext {
  limits: HuntExecutionLimits;
  anchorTime: Date;
  // Per-execution caches: a `matches` pattern/flags pair and a `during` window string are query
  // constants, so compile/resolve them once instead of per scanned row. Hunt regex flags are
  // restricted to [imsu] (no g/y), so a cached instance carries no lastIndex state between .test()
  // calls. Both caches die with the request.
  regexCache: Map<string, RegExp>;
  duringCache: Map<string, { fromMs: number; toMs: number }>;
  iocLinks: HuntIocLinks; // #3460: read once per hunt, for `ioc =` leaves only
  // #3862: the scan clock, so a slow regex is stopped per row instead of only between pages.
  startedAt: number;
  signal?: AbortSignal;
}

const SEVERITY_RANK = new Map([
  ["info", 0],
  ["low", 1],
  ["medium", 2],
  ["high", 3],
  ["critical", 4],
]);

export function canonicalSeverity(value: string): string {
  const lower = value.toLowerCase();
  return SEVERITY_RANK.has(lower) ? lower.charAt(0).toUpperCase() + lower.slice(1) : value;
}

export class HuntQueryExecutionError extends Error {
  readonly name: string = "HuntQueryExecutionError";

  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export class HuntQueryLimitError extends HuntQueryExecutionError {
  readonly name = "HuntQueryLimitError";

  constructor(
    readonly resource: string,
    limit: number,
    hint?: string,
    unit?: string,
  ) {
    const bound = unit ? `${limit} ${unit}` : String(limit);
    super("resource_limit", `Query exceeded the ${resource} limit (${bound})${hint ? `. ${hint}` : ""}`);
  }
}

export class HuntQueryCancelledError extends HuntQueryExecutionError {
  readonly name = "HuntQueryCancelledError";

  constructor() {
    super("cancelled", "Query execution was cancelled");
  }
}

function isParameter(value: HuntValue | undefined): value is {
  kind: "parameter";
  name: string;
} {
  return value != null && typeof value === "object" && value.kind === "parameter";
}

export function resolveValue(
  value: HuntValue | undefined,
  parameters: HuntParameters,
): string | number | boolean | null | undefined {
  if (!isParameter(value)) return value;
  if (!Object.prototype.hasOwnProperty.call(parameters, value.name)) {
    throw new HuntQueryExecutionError("missing_parameter", `Missing required parameter $${value.name}`);
  }
  return parameters[value.name];
}

function durationMs(text: string): number | null {
  const match = /^(?:last|past)\s+(\d+(?:\.\d+)?)\s*(ms|s|m|h|d|w)$/i.exec(text.trim());
  if (!match) return null;
  const scale: Record<string, number> = {
    ms: 1,
    s: 1_000,
    m: 60_000,
    h: 3_600_000,
    d: 86_400_000,
    w: 604_800_000,
  };
  return Number(match[1]) * scale[match[2].toLowerCase()];
}

export function duringRange(raw: string, anchorTime: Date): { from: string; to: string } | null {
  const relative = durationMs(raw);
  if (relative != null) {
    return {
      from: new Date(anchorTime.getTime() - relative).toISOString(),
      to: anchorTime.toISOString(),
    };
  }
  const absolute = raw.split(/\s+(?:to|\.\.)\s+/i);
  if (
    absolute.length === 2 &&
    Number.isFinite(Date.parse(absolute[0])) &&
    Number.isFinite(Date.parse(absolute[1]))
  ) {
    return {
      from: new Date(absolute[0]).toISOString(),
      to: new Date(absolute[1]).toISOString(),
    };
  }
  return null;
}

function comparable(
  field: string,
  value: string | number | boolean | null,
): string | number | boolean | null {
  if (value == null) return null;
  const fieldType = resolveHuntField(field)?.type;
  if (field === "severity") {
    return SEVERITY_RANK.get(String(value).toLowerCase()) ?? -1;
  }
  if (field === "event.outcome") {
    const normalized = String(value).toLowerCase();
    return normalized === "failure" ? "failed" : normalized;
  }
  if (fieldType === "timestamp") {
    const parsed = Date.parse(String(value));
    return Number.isFinite(parsed) ? parsed : Number.NaN;
  }
  if (fieldType === "number") return Number(value);
  if (fieldType === "boolean") return value === true || value === "true";
  return String(value);
}

export function scalarValues(
  value: ReturnType<typeof readHuntField>,
): Array<string | number | boolean | null> {
  if (Array.isArray(value)) return value;
  return [value ?? null];
}

function compareScalar(
  field: string,
  actual: string | number | boolean | null,
  predicate: HuntPredicate,
  parameters: HuntParameters,
  context: EvaluationContext,
): boolean {
  const expected = resolveValue(predicate.value, parameters);
  if (predicate.operator === "exists") {
    return actual != null && (typeof actual !== "string" || actual.length > 0);
  }
  if (predicate.operator === "during") {
    if (actual == null || typeof expected !== "string") return false;
    let window = context.duringCache.get(expected);
    if (!window) {
      const range = duringRange(expected, context.anchorTime);
      if (!range) {
        throw new HuntQueryExecutionError(
          "invalid_time_window",
          `Invalid time window ${JSON.stringify(expected)}`,
        );
      }
      window = { fromMs: Date.parse(range.from), toMs: Date.parse(range.to) };
      context.duringCache.set(expected, window);
    }
    const time = Date.parse(String(actual));
    return Number.isFinite(time) && time >= window.fromMs && time <= window.toMs;
  }
  if (predicate.operator === "matches") {
    const pattern = String(expected ?? "");
    // NUL-joined so a pattern that itself ends in a flag letter can never collide with another
    // pattern+flags pair (a regex pattern cannot contain a raw NUL).
    const cacheKey = `${pattern}\u0000${predicate.regexFlags ?? ""}`;
    let regex = context.regexCache.get(cacheKey);
    if (!regex) {
      regex = compileHuntRegex(pattern, predicate.regexFlags);
      context.regexCache.set(cacheKey, regex);
    }
    const hit = guardedRegexTest(regex, String(actual ?? ""), context);
    checkRuntime(context.startedAt, context.limits, context.signal);
    return hit;
  }
  if (predicate.operator === "contains") {
    return String(actual ?? "")
      .toLowerCase()
      .includes(String(expected ?? "").toLowerCase());
  }
  const left = comparable(field, actual);
  const right = comparable(field, expected ?? null);
  if (predicate.operator === "between") {
    const upperValue = resolveValue(predicate.upper, parameters);
    const upper = comparable(field, upperValue ?? null);
    return left != null && right != null && upper != null && left >= right && left <= upper;
  }
  switch (predicate.operator) {
    case "=":
      return left === right;
    case "!=":
      return left !== right;
    case ">":
      return left != null && right != null && left > right;
    case ">=":
      return left != null && right != null && left >= right;
    case "<":
      return left != null && right != null && left < right;
    case "<=":
      return left != null && right != null && left <= right;
    default:
      return false;
  }
}

export function evaluate(
  expression: HuntExpression,
  event: ForensicEvent,
  parameters: HuntParameters,
  context: EvaluationContext,
): boolean {
  if (expression.kind === "boolean") {
    if (expression.operator === "and") {
      return (
        evaluate(expression.left, event, parameters, context) &&
        evaluate(expression.right, event, parameters, context)
      );
    }
    return (
      evaluate(expression.left, event, parameters, context) ||
      evaluate(expression.right, event, parameters, context)
    );
  }
  if (expression.kind === "not") {
    return !evaluate(expression.operand, event, parameters, context);
  }
  if (
    expression.field === "ioc" &&
    expression.operator === "=" &&
    iocLinkMatches(context.iocLinks, resolveValue(expression.value, parameters), event.id)
  ) {
    return true;
  }
  const value = readHuntField(event, expression.field);
  if (expression.operator === "exists") {
    return scalarValues(value).some((item) =>
      compareScalar(expression.field, item, expression, parameters, context),
    );
  }
  return scalarValues(value).some((item) =>
    compareScalar(expression.field, item, expression, parameters, context),
  );
}

// #3880: a long field's match is interrupted at the remaining time budget instead of blocking.
function guardedRegexTest(regex: RegExp, value: string, context: EvaluationContext): boolean {
  const remainingMs = context.limits.maxDurationMs - (Date.now() - context.startedAt);
  try {
    return testHuntRegex(regex, value, remainingMs);
  } catch (error) {
    if (!(error instanceof HuntRegexTimeoutError)) throw error;
    throw new HuntQueryLimitError(
      "execution time",
      context.limits.maxDurationMs,
      HUNT_QUERY_TIMEOUT_HINT,
      "ms",
    );
  }
}

export function checkRuntime(
  startedAt: number,
  limits: HuntExecutionLimits,
  signal: AbortSignal | undefined,
): void {
  if (signal?.aborted) throw new HuntQueryCancelledError();
  if (Date.now() - startedAt > limits.maxDurationMs) {
    throw new HuntQueryLimitError("execution time", limits.maxDurationMs, HUNT_QUERY_TIMEOUT_HINT, "ms");
  }
}
