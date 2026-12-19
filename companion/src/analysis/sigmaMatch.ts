// Sigma rule evaluation against one raw record, for the import-time engine (#2202). Deterministic,
// pure, no AI. The parser (sigmaRule.ts) decides what a rule means; this file decides whether one
// record satisfies it.
//
// Semantics, per the Sigma specification:
//   - string values compare case-insensitively; `*` and `?` are wildcards, `\*` `\?` `\\` are
//     their literal escapes, and any other backslash is itself;
//   - a value list is an OR, `|all` makes it an AND; a field matches when ANY value it reaches does;
//   - `re` is case-sensitive unless the pattern opens with `(?i)`; `cidr` covers IPv4 and IPv6;
//   - `field: null` matches an absent key or JSON null — never "" and never an empty list.
//
// Results are three-valued. A field lookup that hit its size bound answers "incomplete", and
// Kleene logic carries that through not / and / or, so only a definite `true` is ever a match.
// A regex (a `re` value or a wildcard) that runs out of time on a long value answers "incomplete"
// too (#3903); after a few timeouts a rule stops running its slow regexes on long values.

import { BlockList, isIP } from "node:net";
import {
  createGuardedRegex,
  isRegexTimeout,
  newRegexStrikes,
  type GuardedRegex,
  type RegexStrikes,
} from "./guardedRegex.js";
import { lookupPath, recordText, type SigmaFieldLookup } from "./sigmaLookup.js";
import type {
  SigmaCondition,
  SigmaFieldMatch,
  SigmaRule,
  SigmaScalar,
  SigmaSelection,
} from "./sigmaRuleTypes.js";

export {
  lookupPath,
  SIGMA_LOOKUP_MAX_JSON_CHARS,
  SIGMA_LOOKUP_MAX_LEAVES,
  type SigmaFieldLookup,
} from "./sigmaLookup.js";

type Row = Record<string, unknown>;

export type SigmaTri = boolean | "incomplete";
export type SigmaFieldResolver = (record: Row, field: string) => SigmaFieldLookup;

export interface CompiledSigmaRule {
  readonly rule: SigmaRule;
  evaluate(record: Row, resolve: SigmaFieldResolver): SigmaTri;
  /**
   * Values this rule's regexes left undecided (timed out, or long and skipped after striking out)
   * since it was compiled (#3903). Never reset: read it before and after `evaluate` for one record.
   */
  regexUndecided(): number;
  /** The time budget of each regex / wildcard value test, in compile order (#3914). */
  readonly regexBudgetsMs: readonly number[];
}

/**
 * How one compiled rule's regexes are guarded (#3903, #3914): the timeouts they share, whether the
 * rule ships with the product (generous budget) or is analyst-written (tight), and, when given, a
 * list each compiled regex appends its budget to.
 */
export interface SigmaRegexGuard {
  strikes?: RegexStrikes;
  shipped?: boolean;
  budgets?: number[];
}

function guarded(pattern: string, flags: string, guard: SigmaRegexGuard = {}): GuardedRegex {
  const re = createGuardedRegex(pattern, flags, { strikes: guard.strikes, shipped: guard.shipped });
  guard.budgets?.push(re.budgetMs);
  return re;
}

type ValueTest = (text: string) => boolean;
type Mode = "exact" | "contains" | "startswith" | "endswith";

// ── Kleene three-valued logic ─────────────────────────────────────────────────────────────────

function and3(parts: Iterable<() => SigmaTri>): SigmaTri {
  let unknown = false;
  for (const part of parts) {
    const v = part();
    if (v === false) return false;
    if (v === "incomplete") unknown = true;
  }
  return unknown ? "incomplete" : true;
}

function or3(parts: Iterable<() => SigmaTri>): SigmaTri {
  let unknown = false;
  for (const part of parts) {
    const v = part();
    if (v === true) return true;
    if (v === "incomplete") unknown = true;
  }
  return unknown ? "incomplete" : false;
}

const not3 = (v: SigmaTri): SigmaTri => (v === "incomplete" ? v : !v);

// ── Value tests ───────────────────────────────────────────────────────────────────────────────

const REGEX_META = /[.+^${}()|[\]\\]/;

/** A Sigma string as a regex body plus whether it held a wildcard, escapes resolved. */
function globBody(value: string): { body: string; literal: string; wildcard: boolean } {
  let body = "";
  let literal = "";
  let wildcard = false;
  for (let i = 0; i < value.length; i++) {
    const ch = value[i];
    const next = value[i + 1];
    if (ch === "\\" && (next === "*" || next === "?" || next === "\\")) {
      body += "\\" + next;
      literal += next;
      i++;
    } else if (ch === "*" || ch === "?") {
      body += ch === "*" ? ".*" : ".";
      wildcard = true;
    } else {
      body += REGEX_META.test(ch) ? "\\" + ch : ch;
      literal += ch;
    }
  }
  return { body, literal, wildcard };
}

/**
 * One Sigma string value as a test, in the given mode. Exported for analyst exclusions (#2218).
 * A wildcard value runs under the regex time guard and may throw RegexTimeoutError (#3903).
 */
export function stringTest(value: SigmaScalar, mode: Mode, guard?: SigmaRegexGuard): ValueTest {
  const { body, literal, wildcard } = globBody(String(value));
  if (wildcard) {
    const anchored =
      mode === "exact"
        ? `^${body}$`
        : mode === "startswith"
          ? `^${body}`
          : mode === "endswith"
            ? `${body}$`
            : body;
    const re = guarded(anchored, "is", guard);
    return (text) => re.test(text);
  }
  const want = literal.toLowerCase();
  if (mode === "exact") return (text) => text.toLowerCase() === want;
  if (mode === "contains") return (text) => text.toLowerCase().includes(want);
  if (mode === "startswith") return (text) => text.toLowerCase().startsWith(want);
  return (text) => text.toLowerCase().endsWith(want);
}

/** Sigma `re` values are RE2: lift a leading inline flag group and spell named groups the JS way. */
function regexTest(value: SigmaScalar, guard: SigmaRegexGuard): ValueTest {
  const pattern = String(value);
  const inline = /^\(\?([imsU]+)\)/.exec(pattern);
  const body = (inline ? pattern.slice(inline[0].length) : pattern).replace(/\(\?P</g, "(?<");
  const flags = [...new Set((inline?.[1] ?? "").replace(/U/g, ""))].join("");
  const re = guarded(body, flags, guard);
  return (text) => re.test(text);
}

/** One value test as a tri-state: a regex that ran out of time is undecided, never a non-match. */
function tryTest(test: ValueTest, text: string): SigmaTri {
  try {
    return test(text);
  } catch (error) {
    if (isRegexTimeout(error)) return "incomplete";
    throw error;
  }
}

/** One value test over a lookup's values: a hit on any wins; a timeout on one leaves it undecided. */
function testValues(test: ValueTest, values: SigmaFieldLookup["values"]): SigmaTri {
  let unknown = false;
  for (const v of values) {
    if (v === null) continue;
    const r = tryTest(test, v);
    if (r === true) return true;
    if (r === "incomplete") unknown = true;
  }
  return unknown ? "incomplete" : false;
}

function cidrTest(value: SigmaScalar): ValueTest {
  const [addr, bits] = String(value).split("/");
  const family = isIP(addr) === 6 ? "ipv6" : "ipv4";
  const list = new BlockList();
  list.addSubnet(addr, Number(bits), family);
  return (text) => {
    const kind = isIP(text.trim());
    return kind !== 0 && list.check(text.trim(), kind === 6 ? "ipv6" : "ipv4");
  };
}

function numericTest(value: SigmaScalar, op: "gt" | "gte" | "lt" | "lte"): ValueTest {
  const want = Number(value);
  return (text) => {
    if (!text.trim()) return false;
    const n = Number(text);
    if (!Number.isFinite(n)) return false;
    return op === "gt" ? n > want : op === "gte" ? n >= want : op === "lt" ? n < want : n <= want;
  };
}

function valueTest(field: SigmaFieldMatch, value: SigmaScalar, guard: SigmaRegexGuard): ValueTest {
  const mods = field.modifiers;
  if (mods.includes("re")) return regexTest(value, guard);
  if (mods.includes("cidr")) return cidrTest(value);
  for (const op of ["gt", "gte", "lt", "lte"] as const) if (mods.includes(op)) return numericTest(value, op);
  const mode: Mode = mods.includes("contains")
    ? "contains"
    : mods.includes("startswith")
      ? "startswith"
      : mods.includes("endswith")
        ? "endswith"
        : "exact";
  return stringTest(value, mode, guard);
}

// ── Fields, selections, condition ─────────────────────────────────────────────────────────────

type FieldEval = (lookup: SigmaFieldLookup) => SigmaTri;

/**
 * Whether a lookup holds a value for `exists` (#2499). A null, an empty string or an empty array does
 * not count: flattened CSV / SIEM exports write every column on every row, so an `errorCode` column
 * that is empty on a successful call must not read as "this call failed".
 */
const holdsValue = (l: SigmaFieldLookup): boolean => l.values.some((v) => v !== null && v !== "");

function compileField(field: SigmaFieldMatch, guard: SigmaRegexGuard): FieldEval {
  if (field.exists !== undefined) {
    const want = field.exists;
    // A retained value settles it; with none, a truncated lookup cannot establish absence.
    return (l) => (holdsValue(l) ? want : l.incomplete ? "incomplete" : !want);
  }
  if (field.nullValue) {
    // Absent or JSON null. A retained non-null value settles it (false); otherwise a truncated
    // lookup cannot establish absence, so the answer is unknown, never a match (Codex review).
    return (l) => {
      if (l.values.some((v) => v !== null)) return false;
      if (l.incomplete) return "incomplete";
      return !l.present || l.values.length > 0;
    };
  }
  const tests = field.values.map((v) => valueTest(field, v, guard));
  const all = field.modifiers.includes("all");
  // Plain loops, no per-record closures: the import pass runs this for every rule on every record.
  // Per value: a timed-out value never masks a definite hit from a sibling value or text.
  return (l) => {
    let timedOut = false;
    for (const t of tests) {
      const r = testValues(t, l.values);
      if (all && r === false) return l.incomplete ? "incomplete" : false;
      if (!all && r === true) return true;
      if (r === "incomplete") timedOut = true;
    }
    if (all) return timedOut ? "incomplete" : true;
    return timedOut || l.incomplete ? "incomplete" : false;
  };
}

type SelectionEval = (record: Row, resolve: SigmaFieldResolver) => SigmaTri;

function compileFieldMap(fields: readonly SigmaFieldMatch[], guard: SigmaRegexGuard): SelectionEval {
  const compiled = fields.map((f) => ({ name: f.field, run: compileField(f, guard) }));
  return (record, resolve) => and3(compiled.map((c) => () => c.run(resolve(record, c.name))));
}

function compileSelection(sel: SigmaSelection, guard: SigmaRegexGuard): SelectionEval {
  if (sel.kind === "map") return compileFieldMap(sel.fields, guard);
  if (sel.kind === "list") {
    const alts = sel.alternatives.map((a) => compileFieldMap(a, guard));
    return (record, resolve) => or3(alts.map((a) => () => a(record, resolve)));
  }
  const tests = sel.values.map((v) => stringTest(v, "contains", guard));
  return (record) => {
    const text = recordText(record);
    if (text === undefined) return "incomplete";
    return or3(tests.map((t) => () => tryTest(t, text)));
  };
}

function evalCondition(cond: SigmaCondition, sel: (name: string) => SigmaTri): SigmaTri {
  switch (cond.kind) {
    case "ref":
      return sel(cond.name);
    case "not":
      return not3(evalCondition(cond.operand, sel));
    case "and":
      return and3(cond.operands.map((o) => () => evalCondition(o, sel)));
    case "or":
      return or3(cond.operands.map((o) => () => evalCondition(o, sel)));
    case "oneOf":
      return or3(cond.names.map((n) => () => sel(n)));
    case "allOf":
      return and3(cond.names.map((n) => () => sel(n)));
  }
}

/**
 * Compile a parsed rule once; throws only when a `re` value is not a valid JS regex. `shipped` = the
 * rule comes from a release the product ships or downloads (#3914): its regexes get the generous
 * budget. Without it the rule is treated as analyst-written (a dry-run paste) and stays tight.
 */
export function compileSigmaRule(rule: SigmaRule, options: { shipped?: boolean } = {}): CompiledSigmaRule {
  // Shared by every regex of this rule: after a few timeouts its slow regexes stop running on long
  // values (they answer "incomplete"), which bounds the cost of one rule over a whole import (#3903).
  const strikes = newRegexStrikes();
  const budgets: number[] = [];
  const guard: SigmaRegexGuard = { strikes, shipped: options.shipped === true, budgets };
  const selections = new Map(rule.detection.selections.map((s) => [s.name, compileSelection(s, guard)]));
  return {
    rule,
    regexBudgetsMs: budgets,
    regexUndecided: () => strikes.undecided ?? 0,
    evaluate(record, resolve) {
      const memo = new Map<string, SigmaTri>();
      const sel = (name: string): SigmaTri => {
        const known = memo.get(name);
        if (known !== undefined) return known;
        const run = selections.get(name);
        const v: SigmaTri = run ? run(record, resolve) : false;
        memo.set(name, v);
        return v;
      };
      return evalCondition(rule.detection.condition, sel);
    },
  };
}

/** The plain-path resolver: a field name is the path it names. */
export const plainResolver: SigmaFieldResolver = (record, field) => lookupPath(record, field);
