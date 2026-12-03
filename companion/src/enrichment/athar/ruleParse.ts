// Parse one Athar rule file into the evaluator's model (#3168). YAML is read with the `failsafe`
// schema so every scalar keeps the text the rule wrote — Athar spec §6: a value for a string or hex
// field is the rule's text even where YAML would read a number (`0100` stays `0100`); int fields,
// `exists` and the numeric comparisons are converted here by field type. Anything outside the
// grammar the rule set uses is refused with a reason, never half-evaluated.

import { parseDocument } from "yaml";
import { parseCondition } from "./condition.js";
import { translateRe2 } from "./regex.js";
import type {
  AtharRule,
  ExtractSpec,
  FieldTest,
  MatchMode,
  NumericOp,
  Selection,
  TlsConstraint,
} from "./types.js";
import type { FingerprintConfidence } from "../../analysis/serviceFingerprintTypes.js";

export type ParseOutcome =
  | { kind: "rule"; rule: AtharRule; warnings: string[] }
  | { kind: "active" } // needs a custom probe (an active request): left out by design
  | { kind: "skip"; reason: string };

export interface ParseContext {
  bundled: boolean;
  /** Base for rule links, e.g. https://github.com/Athar-HQ/Athar/blob/<sha>/rules/ — bundled only. */
  urlBase?: string;
}

const CONFIDENCES = new Set<FingerprintConfidence>(["low", "medium", "high", "certain"]);
const MODES = new Set<MatchMode>(["contains", "startswith", "endswith", "re"]);
const NUMERIC = new Set<NumericOp>(["gt", "gte", "lt", "lte"]);
const INACTIVE_STATUS = new Set(["deprecated", "unsupported"]);

class RuleError extends Error {}

type Raw = Record<string, unknown>;
const isMap = (v: unknown): v is Raw => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string | undefined => (typeof v === "string" && v.trim() ? v.trim() : undefined);

function scalarList(v: unknown, where: string): string[] {
  const list = Array.isArray(v) ? v : [v];
  if (!list.length) throw new RuleError(`${where}: empty value list`);
  return list.map((x) => {
    if (typeof x !== "string") throw new RuleError(`${where}: values must be scalars`);
    return x;
  });
}

function fieldTest(key: string, value: unknown, where: string): FieldTest | null {
  const [field, ...mods] = key.split("|");
  if (field === "probe") {
    if (scalarList(value, where).every((v) => v === "default")) return null;
    throw new RuleError(`${where}: custom probe`);
  }
  if (!/^[a-z][a-z0-9_.-]*$/i.test(field)) throw new RuleError(`${where}: bad field "${field}"`);
  const t: FieldTest = { field: field.toLowerCase(), mode: "exact", all: false, cased: false, values: [] };
  for (const m of mods) {
    if (MODES.has(m as MatchMode)) t.mode = m as MatchMode;
    else if (NUMERIC.has(m as NumericOp)) t.numeric = m as NumericOp;
    else if (m === "all") t.all = true;
    else if (m === "cased") t.cased = true;
    else if (m === "exists") t.exists = true;
    else throw new RuleError(`${where}: unsupported modifier "${m}"`);
  }
  const values = scalarList(value, where);
  if (t.exists !== undefined) {
    const v = values[0]?.trim().toLowerCase();
    if (values.length !== 1 || (v !== "true" && v !== "false"))
      throw new RuleError(`${where}: exists takes true or false`);
    t.exists = v === "true";
    return t;
  }
  t.values = values;
  if (t.numeric && values.some((v) => !Number.isFinite(Number(v))))
    throw new RuleError(`${where}: numeric comparison needs a number`);
  if (t.mode === "re") {
    t.regexes = values.map((v) => {
      const r = translateRe2(v);
      if (!r.ok) throw new RuleError(`${where}: regex refused (${r.reason})`);
      return r.regex;
    });
  }
  return t;
}

function selection(name: string, raw: unknown): Selection {
  if (name.startsWith("keywords")) throw new RuleError(`${name}: keyword selections are not supported`);
  const maps = Array.isArray(raw) ? raw : [raw];
  if (!maps.length) throw new RuleError(`${name}: empty selection`);
  return maps.map((m, i) => {
    if (!isMap(m)) throw new RuleError(`${name}: a selection must be a map or a list of maps`);
    const tests = Object.entries(m)
      .map(([k, v]) => fieldTest(k, v, `${name}[${i}].${k}`))
      .filter((t): t is FieldTest => t !== null);
    if (!tests.length) throw new RuleError(`${name}: no field test`);
    return tests;
  });
}

function extracts(raw: unknown, warnings: string[]): ExtractSpec[] {
  if (!isMap(raw)) return [];
  const out: ExtractSpec[] = [];
  for (const [name, spec] of Object.entries(raw)) {
    const field = isMap(spec) ? str(spec.field) : undefined;
    const pattern = isMap(spec) && typeof spec.regex === "string" ? spec.regex : undefined;
    if (!field || pattern === undefined) {
      warnings.push(`extract "${name}" left out (only field + regex is supported)`);
      continue;
    }
    const r = translateRe2(pattern);
    if (!r.ok) {
      warnings.push(`extract "${name}" left out: regex refused (${r.reason})`);
      continue;
    }
    out.push({ name, field: field.toLowerCase(), regex: r.regex });
  }
  return out;
}

function author(v: unknown): string | undefined {
  if (Array.isArray(v)) return v.filter((x) => typeof x === "string" && x.trim()).join(", ") || undefined;
  return str(v);
}

function variantOf(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return raw.flatMap((r) => (isMap(r) && str(r.type) === "variant-of" && str(r.id) ? [str(r.id)!] : []));
}

function build(doc: Raw, path: string, ctx: ParseContext): ParseOutcome {
  const warnings: string[] = [];
  const title = str(doc.title);
  const id = str(doc.id);
  if (!title || !id) throw new RuleError("missing title or id");
  if (INACTIVE_STATUS.has(str(doc.status) ?? "")) throw new RuleError(`status ${str(doc.status)}`);
  if (isMap(doc.probes) && Object.keys(doc.probes).length) return { kind: "active" };
  const det = doc.detection;
  if (!isMap(det) || typeof det.condition !== "string") throw new RuleError("detection needs a condition");
  const selections = new Map<string, Selection>();
  for (const [name, raw] of Object.entries(det))
    if (name !== "condition") selections.set(name, selection(name, raw));
  const condition = parseCondition(det.condition, [...selections.keys()]);
  const ident = isMap(doc.identifies) ? doc.identifies : {};
  const category = str(ident.category);
  if (!category) throw new RuleError("identifies.category is missing");
  const confidence = str(doc.confidence) as FingerprintConfidence | undefined;
  if (!confidence || !CONFIDENCES.has(confidence)) throw new RuleError("confidence is missing or invalid");
  const target = isMap(doc.target) ? doc.target : {};
  const tlsRaw = str(target.tls) ?? "auto";
  if (!["auto", "required", "none"].includes(tlsRaw)) throw new RuleError(`target.tls "${tlsRaw}"`);
  const rule: AtharRule = {
    id,
    title,
    author: author(doc.author),
    path,
    url:
      ctx.bundled && ctx.urlBase
        ? `${ctx.urlBase}${path.split("/").map(encodeURIComponent).join("/")}`
        : undefined,
    bundled: ctx.bundled,
    category,
    confidence,
    family: str(ident.family),
    product: str(ident.product),
    vendor: str(ident.vendor),
    variantOf: variantOf(doc.related),
    tls: tlsRaw as TlsConstraint,
    selections,
    condition,
    extract: extracts(doc.extract, warnings),
  };
  return { kind: "rule", rule, warnings };
}

/** Parse one rule file's text. Never throws: a bad rule comes back as `skip` with the reason. */
export function parseRule(text: string, path: string, ctx: ParseContext): ParseOutcome {
  try {
    const doc = parseDocument(text, { schema: "failsafe", uniqueKeys: true });
    if (doc.errors.length)
      return { kind: "skip", reason: `YAML error: ${doc.errors[0].message.split("\n")[0]}` };
    const js: unknown = doc.toJS();
    if (!isMap(js)) return { kind: "skip", reason: "not a YAML map" };
    return build(js, path, ctx);
  } catch (err) {
    return { kind: "skip", reason: (err as Error).message.split("\n")[0] };
  }
}
