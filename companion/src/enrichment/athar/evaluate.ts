// Evaluate one Athar rule against one service's fields (#3168), three-valued (Kleene). Only a
// definite `true` is a match. String comparison ignores case unless `cased`; Sigma wildcards `*`
// and `?` work in non-`re` values (`\*`, `\?`, `\\` are literals); a list field matches when any
// element does. Every input is capped at 1 MiB before it is compared or handed to a regex.

import { evalCondition, triAnd, triOr } from "./condition.js";
import { INT_FIELDS, resolveField, type ServiceFields } from "./fields.js";
import type { AtharRule, FieldTest, Selection, Tri } from "./types.js";

export const MAX_VALUE_CHARS = 1024 * 1024;
const MAX_EXTRACT_CHARS = 200;

type GlobToken = { lit: string } | { star: true } | { one: true };

/** Split a Sigma value into literals and wildcards; null when it holds no wildcard. */
function globTokens(value: string): GlobToken[] | null {
  const out: GlobToken[] = [];
  let lit = "";
  let wild = false;
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (c === "\\" && (value[i + 1] === "*" || value[i + 1] === "?" || value[i + 1] === "\\")) {
      lit += value[++i];
      continue;
    }
    if (c === "*" || c === "?") {
      wild = true;
      if (lit) out.push({ lit });
      lit = "";
      out.push(c === "*" ? { star: true } : { one: true });
      continue;
    }
    lit += c;
  }
  if (lit) out.push({ lit });
  return wild ? out : null;
}

/** The value with Sigma escapes resolved (only used when it has no wildcard). */
function unescapeValue(value: string): string {
  return value.replace(/\\([*?\\])/g, "$1");
}

// Iterative glob match with single-star backtracking: O(n·m) worst case, never exponential.
function globMatch(tokens: GlobToken[], text: string): boolean {
  const chars: string[] = [];
  for (const t of tokens) {
    if ("lit" in t) for (const ch of t.lit) chars.push(ch);
    else chars.push("star" in t ? "\u0000*" : "\u0000?");
  }
  let p = 0;
  let s = 0;
  let starP = -1;
  let starS = 0;
  while (s < text.length) {
    if (p < chars.length && (chars[p] === "\u0000?" || chars[p] === text[s])) {
      p++;
      s++;
    } else if (p < chars.length && chars[p] === "\u0000*") {
      starP = p++;
      starS = s;
    } else if (starP >= 0) {
      p = starP + 1;
      s = ++starS;
    } else return false;
  }
  while (p < chars.length && chars[p] === "\u0000*") p++;
  return p === chars.length;
}

function stringMatch(test: FieldTest, value: string, field: string, idx: number): boolean {
  const text = value.length > MAX_VALUE_CHARS ? value.slice(0, MAX_VALUE_CHARS) : value;
  if (test.mode === "re") return test.regexes![idx].test(text);
  const raw = test.values[idx];
  if (test.mode === "exact" && INT_FIELDS.has(field) && /^-?\d+$/.test(raw.trim()))
    return Number(text) === Number(raw.trim());
  const fold = (s: string): string => (test.cased ? s : s.toLowerCase());
  const tokens = globTokens(raw);
  const subject = fold(text);
  if (!tokens) {
    const needle = fold(unescapeValue(raw));
    if (test.mode === "exact") return subject === needle;
    if (test.mode === "contains") return subject.includes(needle);
    if (test.mode === "startswith") return subject.startsWith(needle);
    return subject.endsWith(needle);
  }
  const folded = tokens.map((t) => ("lit" in t ? { lit: fold(t.lit) } : t));
  const star: GlobToken = { star: true };
  const anchored =
    test.mode === "contains"
      ? [star, ...folded, star]
      : test.mode === "startswith"
        ? [...folded, star]
        : test.mode === "endswith"
          ? [star, ...folded]
          : folded;
  return globMatch(anchored, subject);
}

function numericMatch(test: FieldTest, value: string, idx: number): boolean {
  const a = Number(value);
  const b = Number(test.values[idx]);
  if (!Number.isFinite(a) || !Number.isFinite(b)) return false;
  switch (test.numeric) {
    case "gt":
      return a > b;
    case "gte":
      return a >= b;
    case "lt":
      return a < b;
    default:
      return a <= b;
  }
}

export function evalTest(test: FieldTest, f: ServiceFields): Tri {
  const st = resolveField(f, test.field);
  if (st.kind === "unknown") return "unknown";
  if (test.exists !== undefined) return (st.kind === "present") === test.exists;
  if (st.kind === "absent") return false;
  const one = (idx: number): Tri => {
    const hit = st.values.some((v) =>
      test.numeric ? numericMatch(test, v, idx) : stringMatch(test, v, test.field, idx),
    );
    // A value cut at the cap cannot prove a negative.
    return hit ? true : st.complete ? false : "unknown";
  };
  const results = test.values.map((_, i) => one(i));
  return test.all ? triAnd(results) : triOr(results);
}

export function evalSelection(sel: Selection, f: ServiceFields): Tri {
  return triOr(sel.map((alt) => triAnd(alt.map((t) => evalTest(t, f)))));
}

/** Whether the rule matches the service: true / false / unknown (only true is a match). */
export function evaluateRule(rule: AtharRule, f: ServiceFields): Tri {
  if (rule.tls === "required" && !f.tls) return false;
  if (rule.tls === "none" && f.tls) return false;
  return evalCondition(rule.condition, (name) => evalSelection(rule.selections.get(name)!, f));
}

/** Run `extract` after a match. A failed extraction leaves the value out; it never unmatches. */
export function runExtract(rule: AtharRule, f: ServiceFields): Record<string, string> {
  const out: Record<string, string> = {};
  for (const x of rule.extract) {
    const st = resolveField(f, x.field);
    if (st.kind !== "present") continue;
    for (const v of st.values) {
      const m = x.regex.exec(v.length > MAX_VALUE_CHARS ? v.slice(0, MAX_VALUE_CHARS) : v);
      if (!m) continue;
      const got = m.groups?.[x.name] ?? m[1] ?? m[0];
      const value = (got ?? "").trim().slice(0, MAX_EXTRACT_CHARS);
      if (value) out[x.name] = value;
      break;
    }
  }
  return out;
}
