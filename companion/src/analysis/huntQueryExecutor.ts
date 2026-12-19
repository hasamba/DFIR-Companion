import { randomUUID } from "node:crypto";
import { HuntAggregation, HuntAggregationGroupLimitError } from "./huntQueryAggregation.js";
import {
  decodeHuntCursor,
  encodeHuntCursor,
  HuntCursorError,
  huntCursorFingerprint,
  type HuntCursorState,
} from "./huntQueryCursor.js";
import { readHuntField, resolveHuntField } from "./huntQueryFields.js";
import { compileHuntRegex, HuntRegexTimeoutError, testHuntRegex } from "./huntRegexGuard.js";
import {
  DEFAULT_HUNT_QUERY_TIMEOUT_MS,
  HUNT_QUERY_NARROWING_HINT,
  HUNT_QUERY_TIMEOUT_HINT,
} from "./huntQueryTimeout.js";
import type {
  HuntDataset,
  HuntExpression,
  HuntParameters,
  HuntPipelineStage,
  HuntPredicate,
  HuntValue,
  ParsedHuntQuery,
} from "./huntQueryTypes.js";
import type { ForensicEvent } from "./stateTypes.js";
import {
  iocEqualityValues,
  iocLinkMatches,
  NO_IOC_LINKS,
  toHuntIocLinks,
  type HuntIocLinks,
} from "./huntIocLinks.js";

export interface HuntIndexedPlan {
  /** #3470: host.name / event.source seed the evaluator-exact value entries, not the single columns. */
  huntHost?: string;
  huntSource?: string;
  severity?: string;
  entityId?: string;
  from?: string;
  to?: string;
  ioc?: string;
  /** #3456: set for `ioc=` only — also match indicators named in the description/message. */
  iocIncludesText?: boolean;
  technique?: string;
}

export interface HuntSourceRequest {
  caseId: string;
  dataset: HuntDataset;
  plan: HuntIndexedPlan;
  cursor: number | null;
  limit: number;
  /** #3460: ordinals of the rows case IOCs with the `ioc=` value were extracted from, ascending. */
  iocLinkedOrdinals?: readonly number[];
}

export interface HuntEventPage {
  events: ForensicEvent[];
  nextCursor: number | null;
}

export interface HuntEventSource {
  readPage(request: HuntSourceRequest): Promise<HuntEventPage>;
  /** One-time index preparation the plan needs, awaited before the scan clock starts (#3456). */
  prepare?(request: Pick<HuntSourceRequest, "caseId" | "dataset" | "plan">): Promise<void>;
  /** #3460: per value, the events case IOCs with that value were extracted from (huntIocLinks.ts). */
  iocLinks?(
    request: Pick<HuntSourceRequest, "caseId" | "dataset">,
    values: readonly string[],
  ): Promise<{ ids: Record<string, readonly string[]>; ordinals: Record<string, readonly number[]> }>;
}

export interface HuntExecutionLimits {
  maxScannedRows: number;
  maxDurationMs: number;
  maxGroups: number;
  maxMaterializedRows: number;
  maxRegexEvaluations: number;
  scanPageSize: number;
}

export interface HuntExecutionOptions {
  caseId: string;
  dataset: HuntDataset;
  parsed: ParsedHuntQuery;
  source: HuntEventSource;
  parameters?: HuntParameters;
  cursor?: string;
  limit?: number;
  now?: Date;
  signal?: AbortSignal;
  limits?: Partial<HuntExecutionLimits>;
  executionId?: string;
}

export interface HuntExecutionResult {
  dataset: HuntDataset;
  executionId: string;
  columns: string[];
  rows: Array<Record<string, string | number | boolean | null>>;
  events: ForensicEvent[];
  nextCursor: string | null;
  // More matches exist than this response carries: another page, or rows a sort/group cut (#3220).
  truncated: boolean;
  matched: number;
  scanned: number;
  durationMs: number;
  explanation: string;
}

interface EvaluationContext {
  regexEvaluations: number;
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

const DEFAULT_LIMITS: HuntExecutionLimits = {
  maxScannedRows: 100_000,
  maxDurationMs: DEFAULT_HUNT_QUERY_TIMEOUT_MS,
  maxGroups: 5_000,
  maxMaterializedRows: 10_000,
  maxRegexEvaluations: 50_000,
  scanPageSize: 250,
};
const DEFAULT_RESULT_LIMIT = 100;
const MAX_RESULT_LIMIT = 1_000;
const SEVERITY_RANK = new Map([
  ["info", 0],
  ["low", 1],
  ["medium", 2],
  ["high", 3],
  ["critical", 4],
]);

function canonicalSeverity(value: string): string {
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

function resolveValue(
  value: HuntValue | undefined,
  parameters: HuntParameters,
): string | number | boolean | null | undefined {
  if (!isParameter(value)) return value;
  if (!Object.prototype.hasOwnProperty.call(parameters, value.name)) {
    throw new HuntQueryExecutionError("missing_parameter", `Missing required parameter $${value.name}`);
  }
  return parameters[value.name];
}

/** Throw the typed missing_parameter error for any $parameter the query names but no value covers. */
export function assertHuntParameters(parsed: ParsedHuntQuery, parameters: HuntParameters): void {
  for (const name of parsed.parameters) {
    resolveValue({ kind: "parameter", name }, parameters);
  }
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

function duringRange(raw: string, anchorTime: Date): { from: string; to: string } | null {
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

function scalarValues(value: ReturnType<typeof readHuntField>): Array<string | number | boolean | null> {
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
    context.regexEvaluations++;
    if (context.regexEvaluations > context.limits.maxRegexEvaluations) {
      throw new HuntQueryLimitError("regex evaluations", context.limits.maxRegexEvaluations);
    }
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

function evaluate(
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

function assignPlanPredicate(
  plan: HuntIndexedPlan,
  predicate: HuntPredicate,
  parameters: HuntParameters,
  anchorTime: Date,
): void {
  const value = resolveValue(predicate.value, parameters);
  if (predicate.operator === "=" && typeof value === "string") {
    if (predicate.field === "host.name") plan.huntHost = value || undefined;
    else if (predicate.field === "event.source") plan.huntSource = value || undefined;
    // The evaluator compares severity by rank, case-insensitively; storage holds the canonical
    // spelling, so seed the index with it or `severity = "high"` silently matches nothing (#3457).
    else if (predicate.field === "severity") plan.severity = canonicalSeverity(value);
    else if (predicate.field === "id") plan.entityId = value;
    else if (predicate.field === "mitre.technique") plan.technique = value;
    else if (
      ["ioc", "source.ip", "destination.ip", "file.path", "file.sha256", "file.md5"].includes(predicate.field)
    ) {
      plan.ioc = value;
      if (predicate.field === "ioc") plan.iocIncludesText = true;
      else delete plan.iocIncludesText; // a later structured predicate keeps its tight candidates
    }
  }
  if (predicate.field !== "timestamp") return;
  if (predicate.operator === "during" && typeof value === "string") {
    const range = duringRange(value, anchorTime);
    if (range) Object.assign(plan, range);
  } else if (
    [">", ">="].includes(predicate.operator) &&
    typeof value === "string" &&
    Number.isFinite(Date.parse(value))
  ) {
    plan.from = new Date(value).toISOString();
  } else if (
    ["<", "<="].includes(predicate.operator) &&
    typeof value === "string" &&
    Number.isFinite(Date.parse(value))
  ) {
    plan.to = new Date(value).toISOString();
  } else if (predicate.operator === "between") {
    const upper = resolveValue(predicate.upper, parameters);
    if (
      typeof value === "string" &&
      typeof upper === "string" &&
      Number.isFinite(Date.parse(value)) &&
      Number.isFinite(Date.parse(upper))
    ) {
      plan.from = new Date(value).toISOString();
      plan.to = new Date(upper).toISOString();
    }
  }
}

function collectSafeAndPredicates(expression: HuntExpression, output: HuntPredicate[]): void {
  if (expression.kind === "boolean" && expression.operator === "and") {
    collectSafeAndPredicates(expression.left, output);
    collectSafeAndPredicates(expression.right, output);
  } else if (expression.kind === "predicate") {
    output.push(expression);
  }
}

export function buildHuntIndexedPlan(
  parsed: ParsedHuntQuery,
  parameters: HuntParameters = {},
  anchorTime = new Date(),
): HuntIndexedPlan {
  const plan: HuntIndexedPlan = {};
  const predicates: HuntPredicate[] = [];
  collectSafeAndPredicates(parsed.filter, predicates);
  for (const predicate of predicates) {
    assignPlanPredicate(plan, predicate, parameters, anchorTime);
  }
  return plan;
}

export function explainHuntIndexedPlan(plan: HuntIndexedPlan): string {
  const indexes: string[] = [];
  if (plan.huntHost) indexes.push("host index");
  if (plan.huntSource) indexes.push("source index");
  if (plan.severity) indexes.push("severity index");
  if (plan.entityId) indexes.push("event-id index");
  if (plan.ioc)
    indexes.push(
      plan.iocIncludesText ? "IOC index (with events case IOCs were extracted from)" : "IOC index",
    );
  if (plan.technique) indexes.push("MITRE technique index");
  if (plan.from || plan.to) indexes.push("time index");
  return indexes.length
    ? `SQLite cursor scan seeded by ${indexes.join(", ")}; remaining conditions are verified on each bounded page.`
    : "SQLite cursor scan over bounded pages; no complete timeline is loaded into memory.";
}

function isAnalytical(pipeline: readonly HuntPipelineStage[]): boolean {
  return pipeline.some((stage) =>
    ["group", "count", "stats", "rare", "prevalence", "sort"].includes(stage.kind),
  );
}

function stageLimit(pipeline: readonly HuntPipelineStage[], fallback: number): number {
  const limit = [...pipeline].reverse().find((stage) => stage.kind === "limit");
  return limit?.kind === "limit" ? Math.min(limit.limit, fallback) : fallback;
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

function checkRuntime(startedAt: number, limits: HuntExecutionLimits, signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw new HuntQueryCancelledError();
  if (Date.now() - startedAt > limits.maxDurationMs) {
    throw new HuntQueryLimitError("execution time", limits.maxDurationMs, HUNT_QUERY_TIMEOUT_HINT, "ms");
  }
}

async function executeAnalytical(
  options: ExecutionState,
): Promise<Pick<HuntExecutionResult, "columns" | "rows" | "events" | "matched" | "scanned" | "truncated">> {
  const materialized: ForensicEvent[] = [];
  const rare = options.parsed.pipeline.find((stage) => stage.kind === "rare" || stage.kind === "prevalence");
  const group = options.parsed.pipeline.find((stage) => stage.kind === "group");
  const stats = options.parsed.pipeline.find((stage) => stage.kind === "stats");
  const rawSort =
    !rare && !group && !stats && !options.parsed.pipeline.some((stage) => stage.kind === "count");
  const aggregation = new HuntAggregation(options.parsed.pipeline, options.limits.maxGroups);
  let sourceCursor: number | null = null;
  let scanned = 0;
  let matched = 0;

  do {
    checkRuntime(options.startedAt, options.limits, options.signal);
    const page = await options.source.readPage({
      caseId: options.caseId,
      dataset: options.dataset,
      plan: options.plan,
      iocLinkedOrdinals: options.iocLinkedOrdinals,
      cursor: sourceCursor,
      limit: options.limits.scanPageSize,
    });
    checkRuntime(options.startedAt, options.limits, options.signal);
    for (const event of page.events) {
      scanned++;
      if (scanned > options.limits.maxScannedRows) {
        throw new HuntQueryLimitError(
          "scanned rows",
          options.limits.maxScannedRows,
          HUNT_QUERY_NARROWING_HINT,
        );
      }
      if (!evaluate(options.parsed.filter, event, options.parameters, options.evaluation)) {
        continue;
      }
      matched++;
      if (rawSort) {
        if (materialized.length >= options.limits.maxMaterializedRows) {
          throw new HuntQueryLimitError("materialized rows", options.limits.maxMaterializedRows);
        }
        materialized.push(event);
        continue;
      }
      try {
        aggregation.add(event);
      } catch (error) {
        if (error instanceof HuntAggregationGroupLimitError) {
          throw new HuntQueryLimitError("groups", options.limits.maxGroups);
        }
        throw error;
      }
    }
    sourceCursor = page.nextCursor;
  } while (sourceCursor !== null);

  if (rawSort) {
    const sort = [...options.parsed.pipeline].reverse().find((stage) => stage.kind === "sort");
    if (sort?.kind === "sort") {
      materialized.sort((left, right) => {
        const a = scalarValues(readHuntField(left, sort.field))[0];
        const b = scalarValues(readHuntField(right, sort.field))[0];
        const comparison =
          typeof a === "number" && typeof b === "number"
            ? a - b
            : String(a ?? "").localeCompare(String(b ?? ""));
        return sort.direction === "desc" ? -comparison : comparison;
      });
    }
    return {
      columns: [],
      rows: [],
      events: materialized.slice(0, options.outputLimit),
      matched,
      scanned,
      truncated: materialized.length > options.outputLimit,
    };
  }
  const aggregate = aggregation.finish();
  return {
    ...aggregate,
    rows: aggregate.rows.slice(0, options.outputLimit),
    events: [],
    matched,
    scanned,
    truncated: aggregate.rows.length > options.outputLimit,
  };
}

interface ExecutionState {
  caseId: string;
  dataset: HuntDataset;
  parsed: ParsedHuntQuery;
  source: HuntEventSource;
  parameters: HuntParameters;
  plan: HuntIndexedPlan;
  iocLinkedOrdinals?: readonly number[];
  limits: HuntExecutionLimits;
  outputLimit: number;
  startedAt: number;
  signal?: AbortSignal;
  evaluation: EvaluationContext;
}

async function executeRaw(
  options: ExecutionState,
  cursorState: HuntCursorState,
): Promise<
  Pick<
    HuntExecutionResult,
    "columns" | "rows" | "events" | "matched" | "scanned" | "nextCursor" | "truncated"
  >
> {
  const events: ForensicEvent[] = [];
  let scanned = 0;
  let sourceCursor = cursorState.sourceCursor;
  let skip = cursorState.skip;

  while (events.length < options.outputLimit) {
    checkRuntime(options.startedAt, options.limits, options.signal);
    const pageCursor = sourceCursor;
    const page = await options.source.readPage({
      caseId: options.caseId,
      dataset: options.dataset,
      plan: options.plan,
      iocLinkedOrdinals: options.iocLinkedOrdinals,
      cursor: pageCursor,
      limit: options.limits.scanPageSize,
    });
    checkRuntime(options.startedAt, options.limits, options.signal);
    for (let index = skip; index < page.events.length; index++) {
      scanned++;
      if (scanned > options.limits.maxScannedRows) {
        throw new HuntQueryLimitError(
          "scanned rows",
          options.limits.maxScannedRows,
          HUNT_QUERY_NARROWING_HINT,
        );
      }
      const event = page.events[index];
      if (evaluate(options.parsed.filter, event, options.parameters, options.evaluation)) {
        events.push(event);
      }
      if (events.length >= options.outputLimit) {
        const moreInPage = index + 1 < page.events.length;
        const hasMore = moreInPage || page.nextCursor !== null;
        return {
          truncated: hasMore,
          columns: [],
          rows: [],
          events,
          matched: events.length,
          scanned,
          nextCursor: hasMore
            ? encodeHuntCursor({
                version: 1,
                fingerprint: cursorState.fingerprint,
                sourceCursor: moreInPage ? pageCursor : page.nextCursor,
                skip: moreInPage ? index + 1 : 0,
                anchorTime: cursorState.anchorTime,
              })
            : null,
        };
      }
    }
    if (page.nextCursor === null) break;
    sourceCursor = page.nextCursor;
    skip = 0;
  }
  return {
    columns: [],
    rows: [],
    events,
    matched: events.length,
    scanned,
    nextCursor: null,
    truncated: false,
  };
}

export async function executeHuntQuery(input: HuntExecutionOptions): Promise<HuntExecutionResult> {
  const startedAt = Date.now();
  const parameters = input.parameters ?? {};
  assertHuntParameters(input.parsed, parameters);
  const queryFingerprint = huntCursorFingerprint(input.parsed, input.dataset, parameters);
  let decoded: HuntCursorState | null = null;
  try {
    decoded = input.cursor ? decodeHuntCursor(input.cursor, queryFingerprint) : null;
  } catch (error) {
    if (error instanceof HuntCursorError) {
      throw new HuntQueryExecutionError(
        "invalid_cursor",
        "Cursor is invalid or belongs to a different query",
      );
    }
    throw error;
  }
  const anchorTime = decoded ? new Date(decoded.anchorTime) : (input.now ?? new Date());
  const cursorState: HuntCursorState = decoded ?? {
    version: 1,
    fingerprint: queryFingerprint,
    sourceCursor: null,
    skip: 0,
    anchorTime: anchorTime.toISOString(),
  };
  const limits: HuntExecutionLimits = {
    ...DEFAULT_LIMITS,
    ...input.limits,
    scanPageSize: Math.max(
      1,
      Math.min(500, Math.floor(input.limits?.scanPageSize ?? DEFAULT_LIMITS.scanPageSize)),
    ),
  };
  const requestedLimit = Math.floor(input.limit ?? DEFAULT_RESULT_LIMIT);
  const outputLimit = stageLimit(
    input.parsed.pipeline,
    Math.max(1, Math.min(MAX_RESULT_LIMIT, requestedLimit)),
  );
  const plan = buildHuntIndexedPlan(input.parsed, parameters, anchorTime);
  // A case indexed before #3456 builds the text half of its ioc index once; that is not scan time.
  await input.source.prepare?.({ caseId: input.caseId, dataset: input.dataset, plan });
  const scanStartedAt = Date.now();
  // #3460: resolved once per hunt, inside the scan budget (huntIocLinks.ts).
  const linkValues = iocEqualityValues(input.parsed.filter, (value) => resolveValue(value, parameters));
  const links =
    linkValues.length && input.source.iocLinks
      ? await input.source.iocLinks({ caseId: input.caseId, dataset: input.dataset }, linkValues)
      : null;
  checkRuntime(scanStartedAt, limits, input.signal);
  const iocLinks = links ? toHuntIocLinks(links.ids) : NO_IOC_LINKS;
  const iocLinkedOrdinals = plan.iocIncludesText && plan.ioc ? links?.ordinals[plan.ioc] : undefined;
  const state: ExecutionState = {
    caseId: input.caseId,
    dataset: input.dataset,
    parsed: input.parsed,
    source: input.source,
    parameters,
    plan,
    iocLinkedOrdinals,
    limits,
    outputLimit,
    startedAt: scanStartedAt,
    signal: input.signal,
    evaluation: {
      regexEvaluations: 0,
      limits,
      anchorTime,
      regexCache: new Map(),
      duringCache: new Map(),
      iocLinks,
      startedAt: scanStartedAt,
      signal: input.signal,
    },
  };
  const result = isAnalytical(input.parsed.pipeline)
    ? {
        ...(await executeAnalytical(state)),
        nextCursor: null,
      }
    : await executeRaw(state, cursorState);
  return {
    dataset: input.dataset,
    executionId: input.executionId ?? randomUUID(),
    ...result,
    durationMs: Date.now() - startedAt,
    explanation: explainHuntIndexedPlan(plan),
  };
}
