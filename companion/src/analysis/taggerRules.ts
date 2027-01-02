// Content-based event tagger — the PURE rule layer (Timesketch tagger analyzer, ported to
// Companion's typed event model). Timesketch matches Elasticsearch/Plaso docs with a Lucene
// query_string (`source_short:REG AND key_path:*ProfileList*`); a Companion ForensicEvent is a
// typed struct, so rules match against its REAL fields instead. That is deliberate: a rule that
// references a field the model does not have is a LOAD ERROR here, never a silent no-op.
//
// This module is pure + table-driven + unit-tested (mirrors tradecraftRules.ts). Zod validates and
// COMPILES a ruleset (precompiling every regex once); matchEvent() then evaluates a compiled rule
// against one event. I/O (reading the YAML file) lives in taggerStore.ts; the runner that applies
// matches to a case lives in tagger.ts.
//
// Import-time Sigma rewrites a matched row's description to start with its own head; matchEvent()
// also judges the row with that head removed, so importer-anchored rules still fire (#2350).

import { OTHER_FINDINGS_MARKER, withoutOtherFindings } from "./otherFindingsNote.js";
import {
  createGuardedRegex,
  isRegexTimeout,
  type GuardedRegex,
  type GuardedTestOptions,
} from "./guardedRegex.js";
import { checkRegexSafety } from "./regexSafety.js";
import { splitSigmaOverlay } from "./sigmaOverlay.js";
import { z } from "zod";
import type { ForensicEvent, Severity } from "./stateTypes.js";

// The ForensicEvent fields a rule may match against, grouped by runtime kind so the matcher knows
// how to extract comparable strings. Only fields that carry analyst-meaningful CONTENT are exposed
// (ids, timestamps, screenshot refs and nested objects are intentionally omitted). Extending the
// event model with a new content field is the one reason to touch this list.
const STRING_FIELDS = [
  "description",
  "message",
  "asset",
  "path",
  "artifactName",
  "processName",
  "parentName",
  "commandLine", // the structured command line of a process creation (#1501)
  "sha256",
  "md5",
  "srcIp",
  "dstIp",
  "veloUrl",
  "severity",
  "action",
] as const;
const ARRAY_FIELDS = ["sources", "mitreTechniques", "relatedFindingIds", "provenance"] as const;
const NUMBER_FIELDS = ["port", "pid", "count"] as const;

/** Every field a tagger condition may reference. An unknown field fails validation. */
export const MATCHABLE_FIELDS: readonly string[] = [...STRING_FIELDS, ...ARRAY_FIELDS, ...NUMBER_FIELDS];
const MATCHABLE_SET = new Set(MATCHABLE_FIELDS);
const ARRAY_SET = new Set<string>(ARRAY_FIELDS);
const NUMBER_SET = new Set<string>(NUMBER_FIELDS);

// Per-field character cap on the text a condition scans. `message` can hold an entire PowerShell
// ScriptBlock; capping bounds needless work on pathological inputs. It does NOT bound regex cost:
// two inner wildcards backtrack polynomially and take seconds on 16 KB, so regex conditions run
// under the time guard in guardedRegex.ts (#3903).
export const FIELD_SCAN_CAP = 16_384;

export const SEVERITIES: readonly Severity[] = ["Critical", "High", "Medium", "Low", "Info"];

// ── Raw (YAML) schema ──────────────────────────────────────────────────────────────────────────
// A single condition names one field and exactly one operator.
const stringOrList = z.union([z.string(), z.array(z.string())]);

const rawConditionSchema = z
  .object({
    field: z.string(),
    contains: stringOrList.optional(),
    equals: stringOrList.optional(),
    regex: z.string().optional(),
    flags: z.string().optional(),
    exists: z.boolean().optional(),
  })
  .strict()
  .superRefine((c, ctx) => {
    if (!MATCHABLE_SET.has(c.field)) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: `unknown field "${c.field}" — matchable fields: ${MATCHABLE_FIELDS.join(", ")}`,
      });
    }
    const ops = ["contains", "equals", "regex", "exists"].filter(
      (k) => (c as Record<string, unknown>)[k] !== undefined,
    );
    if (ops.length !== 1) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: `condition on "${c.field}" needs exactly one operator (contains | equals | regex | exists); got ${ops.length}`,
      });
    }
    if (c.flags !== undefined && c.regex === undefined) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: `"flags" is only valid with "regex"` });
    }
    if (c.regex !== undefined) {
      // COST, not just syntax. A tagger condition runs against every imported event's text, which
      // is adversary-controlled; `^(a|aa)+b$` compiles fine and backtracks exponentially. The flags
      // are checked separately because checkRegexSafety only models the pattern.
      // The rule's OWN flags: a condition that asks for "i" is analysed as running with it.
      const safety = checkRegexSafety(c.regex, c.flags ?? "");
      if (!safety.ok) {
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: `invalid regex: ${safety.reason}` });
      }
    }
  });

const rawRuleSchema = z
  .object({
    description: z.string().optional(),
    any: z.array(rawConditionSchema).optional(),
    all: z.array(rawConditionSchema).optional(),
    none: z.array(rawConditionSchema).optional(),
    tags: z.array(z.string()).optional(),
    mitre: z.array(z.string()).optional(),
    severity: z.enum(["Critical", "High", "Medium", "Low", "Info"]).optional(),
    view: z.string().optional(),
  })
  .strict()
  .superRefine((r, ctx) => {
    const hasCondition = (r.any?.length ?? 0) + (r.all?.length ?? 0) + (r.none?.length ?? 0) > 0;
    if (!hasCondition) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "rule needs at least one condition (any | all | none)",
      });
    }
    const hasAction =
      (r.tags?.length ?? 0) + (r.mitre?.length ?? 0) > 0 ||
      r.severity !== undefined ||
      (r.view?.length ?? 0) > 0;
    if (!hasAction) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "rule needs at least one action (tags | mitre | severity | view)",
      });
    }
  });

/** The ruleset as authored: a map of rule id → rule. */
export const rawRulesetSchema = z.record(rawRuleSchema);
export type RawRule = z.infer<typeof rawRuleSchema>;
export type RawRuleset = z.infer<typeof rawRulesetSchema>;

// ── Compiled form ────────────────────────────────────────────────────────────────────────────
type Operator =
  | { kind: "contains"; needles: string[] } // lowercased
  | { kind: "equals"; needles: string[] } // lowercased
  | { kind: "regex"; re: GuardedRegex }
  | { kind: "exists"; want: boolean };

interface CompiledCondition {
  field: string;
  op: Operator;
}

export interface CompiledRule {
  id: string;
  description?: string;
  all: CompiledCondition[];
  any: CompiledCondition[];
  none: CompiledCondition[];
  tags: string[];
  mitre: string[];
  severity?: Severity;
  view?: string;
}

export interface CompiledRuleset {
  rules: CompiledRule[];
}

function asList(v: string | string[]): string[] {
  return Array.isArray(v) ? v : [v];
}

/**
 * Identity of one regex condition (pattern + flags) — how a rule's regex is recognised as one that
 * ships with the product (#3914). The flags are part of it: the same pattern with other flags is not
 * the vetted one.
 */
export function regexPatternKey(pattern: string, flags?: string): string {
  return `${flags ?? ""}\u0000${pattern}`;
}

export interface CompileRulesetOptions {
  /**
   * regexPatternKey()s of the regexes that ship with the product (#3914). A condition whose pattern
   * is in it runs under the generous shipped budget; every other regex keeps the tight budget meant
   * for analyst-written patterns. Absent = every regex is treated as analyst-written.
   */
  shippedPatterns?: ReadonlySet<string>;
}

function compileCondition(
  c: z.infer<typeof rawConditionSchema>,
  shippedPatterns?: ReadonlySet<string>,
): CompiledCondition {
  let op: Operator;
  if (c.contains !== undefined)
    op = { kind: "contains", needles: asList(c.contains).map((s) => s.toLowerCase()) };
  else if (c.equals !== undefined)
    op = { kind: "equals", needles: asList(c.equals).map((s) => s.toLowerCase()) };
  else if (c.regex !== undefined) {
    const shipped = shippedPatterns?.has(regexPatternKey(c.regex, c.flags)) === true;
    op = { kind: "regex", re: createGuardedRegex(c.regex, c.flags, { shipped }) };
  } else op = { kind: "exists", want: c.exists ?? true };
  return { field: c.field, op };
}

/**
 * Validate + compile a raw ruleset (precompiling regexes). Throws a ZodError describing every
 * problem (unknown field, bad operator count, invalid regex/severity, missing condition/action) —
 * an invalid ruleset must never partially load.
 */
export function compileRuleset(raw: unknown, options: CompileRulesetOptions = {}): CompiledRuleset {
  const result = rawRulesetSchema.safeParse(raw);
  if (!result.success) {
    // Flatten Zod issues into a concise, human-readable message (rule id + path → problem) instead
    // of leaking the raw ZodError JSON to the dashboard/editor.
    const lines = result.error.issues.map((i) => {
      const where = i.path.length ? i.path.join(".") : "(ruleset)";
      return `• ${where}: ${i.message}`;
    });
    throw new Error(`invalid tagger ruleset:\n${lines.join("\n")}`);
  }
  const parsed = result.data;
  const compile = (c: z.infer<typeof rawConditionSchema>) => compileCondition(c, options.shippedPatterns);
  const rules: CompiledRule[] = Object.entries(parsed).map(([id, r]) => ({
    id,
    description: r.description,
    all: (r.all ?? []).map(compile),
    any: (r.any ?? []).map(compile),
    none: (r.none ?? []).map(compile),
    tags: r.tags ?? [],
    mitre: r.mitre ?? [],
    severity: r.severity,
    view: r.view,
  }));
  return { rules };
}

// Extract the comparable strings for a field: array fields yield one string per element, scalars a
// single string, numbers their decimal form. Each string is capped (ReDoS/perf). Absent/empty → [].
// Module-level, not a closure inside fieldValues: that runs once per condition per event, and under
// tsx (`npm run dev`) every re-created named closure also paid esbuild's keepNames wrapper (#2362).
function cap(s: string): string {
  return s.length > FIELD_SCAN_CAP ? s.slice(0, FIELD_SCAN_CAP) : s;
}

function fieldValues(event: ForensicEvent, field: string): string[] {
  const raw = (event as unknown as Record<string, unknown>)[field];
  if (raw === undefined || raw === null) return [];
  if (ARRAY_SET.has(field)) {
    if (!Array.isArray(raw)) return [];
    return raw.map((x) => cap(String(x))).filter((s) => s.length > 0);
  }
  if (NUMBER_SET.has(field)) {
    return Number.isFinite(raw) ? [String(raw)] : [];
  }
  const s = cap(String(raw));
  return s.length > 0 ? [s] : [];
}

function conditionMatches(
  event: ForensicEvent,
  cond: CompiledCondition,
  guard?: GuardedTestOptions,
): boolean {
  const values = fieldValues(event, cond.field);
  switch (cond.op.kind) {
    case "exists":
      return cond.op.want ? values.length > 0 : values.length === 0;
    case "contains": {
      const needles = cond.op.needles;
      return values.some((v) => {
        const lv = v.toLowerCase();
        return needles.some((n) => lv.includes(n));
      });
    }
    case "equals": {
      const needles = cond.op.needles;
      return values.some((v) => {
        const lv = v.toLowerCase();
        return needles.some((n) => lv === n);
      });
    }
    case "regex": {
      // The guard resets lastIndex before each test and throws RegexTimeoutError when a long
      // value runs out of time; matchEventGuarded catches it for the whole rule (#3903).
      const re = cond.op.re;
      return values.some((v) => re.test(v, guard));
    }
  }
}

function matchesView(event: ForensicEvent, rule: CompiledRule, guard?: GuardedTestOptions): boolean {
  if (!rule.all.every((c) => conditionMatches(event, c, guard))) return false;
  if (rule.any.length > 0 && !rule.any.some((c) => conditionMatches(event, c, guard))) return false;
  if (rule.none.some((c) => conditionMatches(event, c, guard))) return false;
  return true;
}

const ownViews = new WeakMap<ForensicEvent, { from: string; view: ForensicEvent }>();

function ownWordsView(event: ForensicEvent): ForensicEvent {
  const from = event.description;
  if (typeof from !== "string" || !from.includes(OTHER_FINDINGS_MARKER)) return event;
  const cached = ownViews.get(event);
  if (cached?.from === from) return cached.view;
  const view = { ...event, description: withoutOtherFindings(from) };
  ownViews.set(event, { from, view });
  return view;
}

// The row as its importer wrote it, before import-time Sigma put its head at the start of the
// description (#2350). Built once per event object — the callers loop every rule over one event.
const baseViews = new WeakMap<ForensicEvent, ForensicEvent | null>();

function sigmaBaseView(event: ForensicEvent): ForensicEvent | null {
  const { description, message } = event;
  if (typeof description !== "string" || !description.startsWith("Sigma")) return null;
  if (typeof message !== "string" || !message.includes("Sigma rule: ")) return null;
  const cached = baseViews.get(event);
  if (cached !== undefined) return cached;
  const base = splitSigmaOverlay(description, message).description;
  const view = base === description ? null : { ...event, description: base };
  baseViews.set(event, view);
  return view;
}

/**
 * Whether an event satisfies a compiled rule: all `all` match, ≥1 `any` matches, no `none` matches.
 * A row with a verified import-time Sigma head is judged twice — as stored, and with that head
 * removed — and matches when either view matches as a whole (#2350). Importer-anchored rules
 * (`^AWS …`, `^Entra audit:`) keep matching; a rule anchored on `^Sigma` still matches the stored row.
 */
export function matchEvent(event: ForensicEvent, rule: CompiledRule): boolean {
  return matchEventGuarded(event, rule) === true;
}

/**
 * matchEvent, telling a regex that ran out of time apart from a plain non-match (#3903). A timeout
 * makes the WHOLE rule not fire for this event — it is never read as a `false` condition, which
 * inside `none:` would turn it into a match — and the other view is not tried. With `skipLong` (a
 * rule that struck out this pass) a value long enough to be time-boxed answers "timeout" without
 * running, while short values are evaluated as always.
 */
export function matchEventGuarded(
  stored: ForensicEvent,
  rule: CompiledRule,
  guard?: GuardedTestOptions,
): boolean | "timeout" {
  try {
    // A rule judges this row's own words, never a quoted finding of another row.
    const event = ownWordsView(stored);
    if (matchesView(event, rule, guard)) return true;
    const base = sigmaBaseView(event);
    return base !== null && matchesView(base, rule, guard);
  } catch (error) {
    if (isRegexTimeout(error)) return "timeout";
    throw error;
  }
}

/** Every field a rule's conditions reference, once each, in first-seen order (all → any → none). */
export function ruleFields(rule: CompiledRule): string[] {
  return [...new Set([...rule.all, ...rule.any, ...rule.none].map((c) => c.field))];
}

/** Whether an event carries a non-empty value in `field` — what an `exists: true` condition tests. */
export function hasFieldValue(event: ForensicEvent, field: string): boolean {
  return fieldValues(event, field).length > 0;
}
