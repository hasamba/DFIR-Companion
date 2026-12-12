// Sigma rule → typed detection (#796). Deterministic, pure, no I/O, no AI.
//
// The contract: a rule the Companion understands in full becomes a SigmaRule; anything else comes
// back as the COMPLETE list of what it cannot express, each entry at a YAML path, in a sentence an
// analyst can act on. Nothing is guessed and nothing is dropped — a modifier or construct outside
// the supported set is a refusal, never a best-effort translation. The dashboard (#798) shows these
// lines as written, so they are worded for the analyst, not for a developer.
//
// A Sigma rule is imported content and can be adversary-authored (pasted from a shared repo), so
// sizes are capped before parsing and every `re` value goes through checkRegexSafety.

import { parseAllDocuments } from "yaml";
import { checkRegexSafety } from "./regexSafety.js";
import { parseSigmaCondition } from "./sigmaCondition.js";
import {
  SIGMA_MODIFIERS,
  type SigmaFieldMatch,
  type SigmaLogsource,
  type SigmaModifier,
  type SigmaParseOptions,
  type SigmaParseResult,
  type SigmaRefusal,
  type SigmaRule,
  type SigmaScalar,
  type SigmaSelection,
} from "./sigmaRuleTypes.js";

// Mirrors huntQueryParser.ts (MAX_QUERY_LENGTH 20 000 chars, MAX_REGEX_LENGTH 256): a Sigma rule
// carries a whole detection, so it gets a larger text budget, and the same regex budget.
export const SIGMA_MAX_RULE_BYTES = 64 * 1024;
export const SIGMA_MAX_SELECTIONS = 50;
export const SIGMA_MAX_VALUES_PER_SELECTION = 200;
export const SIGMA_MAX_REGEX_LENGTH = 256;

const NUMERIC_MODIFIERS: ReadonlySet<SigmaModifier> = new Set(["gt", "gte", "lt", "lte"]);
const CIDR_RE = /^[0-9a-fA-F.:]+\/\d{1,3}$/;
const ATTACK_TECHNIQUE_TAG = /^attack\.(t\d{4}(?:\.\d{3})?)$/i;

type Plain = Record<string, unknown>;

const isPlain = (v: unknown): v is Plain => v !== null && typeof v === "object" && !Array.isArray(v);
const isScalar = (v: unknown): v is SigmaScalar =>
  typeof v === "string" || typeof v === "number" || typeof v === "boolean";

/** Collects refusals in document order; a rule is returned only when this stays empty. */
class Refusals {
  readonly list: SigmaRefusal[] = [];
  add(path: string, message: string): void {
    this.list.push({ path, message });
  }
}

// ── YAML boundary ─────────────────────────────────────────────────────────────────────────────

function readDocument(text: string, out: Refusals): Plain | null {
  if (Buffer.byteLength(text, "utf8") > SIGMA_MAX_RULE_BYTES) {
    out.add(
      "yaml",
      `the rule text is too large (over ${SIGMA_MAX_RULE_BYTES / 1024} KB); a Sigma rule is a few hundred bytes`,
    );
    return null;
  }
  const docs = parseAllDocuments(text).filter((d) => d.contents !== null);
  if (docs.length > 1) {
    out.add("yaml", "the text holds more than one YAML document; paste one rule per file");
    return null;
  }
  const doc = docs[0];
  if (!doc) {
    out.add("yaml", "the text is empty; paste one Sigma rule");
    return null;
  }
  if (doc.errors.length) {
    out.add("yaml", `the YAML does not parse: ${doc.errors[0].message.split("\n")[0]}`);
    return null;
  }
  let value: unknown;
  try {
    value = doc.toJS();
  } catch (error) {
    // The yaml package guards itself against anchor/alias expansion bombs by THROWING from toJS()
    // (doc.errors stays empty for that payload — #805). Adversary-authored input is a refusal.
    const reason = error instanceof Error ? error.message.split("\n")[0] : String(error);
    out.add(
      "yaml",
      `the YAML is too complex to read (the parser stopped it: ${reason}); paste a plain Sigma rule without anchors or aliases`,
    );
    return null;
  }
  if (hasCycle(value)) {
    // `sel: &a [*a]` converts without an error into a value that refers to itself; every walk
    // after this point (countValues, readFieldMap) would recurse without end.
    out.add(
      "yaml",
      "the YAML refers to itself through an anchor (a cyclic alias); paste a plain Sigma rule without anchors or aliases",
    );
    return null;
  }
  if (!isPlain(value)) {
    out.add("yaml", "the rule must be a YAML map with title, logsource and detection keys");
    return null;
  }
  return value;
}

/** True when a converted YAML value contains itself. The trail is per path, so a value reached twice by two different aliases is fine. */
function hasCycle(value: unknown, trail = new Set<object>()): boolean {
  if (value === null || typeof value !== "object") return false;
  if (trail.has(value)) return true;
  trail.add(value);
  const children = Array.isArray(value) ? value : Object.values(value);
  const cyclic = children.some((c) => hasCycle(c, trail));
  trail.delete(value);
  return cyclic;
}

// ── Metadata ──────────────────────────────────────────────────────────────────────────────────

function readString(doc: Plain, key: string, out: Refusals): string | undefined {
  const v = doc[key];
  if (v === undefined || v === null) return undefined;
  if (!isScalar(v)) {
    out.add(key, `${key} must be a single value, not a list or a map`);
    return undefined;
  }
  return String(v);
}

function readTags(doc: Plain, out: Refusals): string[] {
  const raw = doc.tags;
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) {
    out.add("tags", "tags must be a list");
    return [];
  }
  const tags: string[] = [];
  raw.forEach((t, i) => {
    if (typeof t === "string") tags.push(t);
    else out.add(`tags[${i}]`, "each tag must be a string");
  });
  return tags;
}

function techniquesFromTags(tags: readonly string[]): string[] {
  const out: string[] = [];
  for (const tag of tags) {
    const m = ATTACK_TECHNIQUE_TAG.exec(tag.trim());
    if (m) out.push(m[1].toUpperCase());
  }
  return out;
}

const CVE_TAG = /^cve\.((?:1999|20\d{2})-\d{4,})$/i;

/**
 * The CVE ids a rule names in its `cve.YYYY-NNNN` tags (#3597), normalised to `CVE-YYYY-NNNN`, in
 * tag order, once each. A rule written for a specific vulnerability carries it here even when its
 * title does not ("ProxyLogon Reset Virtual Directories Based On IIS Log" → cve.2021-26858).
 */
export function cveIdsFromTags(tags: readonly string[]): string[] {
  const out: string[] = [];
  for (const tag of tags) {
    const m = CVE_TAG.exec(tag.trim());
    const id = m ? `CVE-${m[1]}` : "";
    if (id && !out.includes(id)) out.push(id);
  }
  return out;
}

function readLogsource(doc: Plain, out: Refusals): SigmaLogsource | null {
  const raw = doc.logsource;
  if (!isPlain(raw)) {
    out.add("logsource", "logsource is required and must be a map (category / product / service)");
    return null;
  }
  const source: SigmaLogsource = {};
  for (const key of ["category", "product", "service"] as const) {
    const v = raw[key];
    if (v === undefined || v === null) continue;
    if (!isScalar(v)) out.add(`logsource.${key}`, `logsource.${key} must be a single value`);
    else source[key] = String(v);
  }
  return source;
}

// ── Detection: fields and selections ──────────────────────────────────────────────────────────

function readValues(path: string, raw: unknown, out: Refusals): SigmaScalar[] | null {
  if (raw === null || raw === undefined) {
    out.add(path, "a null value is not supported; give the field a value or remove the line");
    return null;
  }
  const items = Array.isArray(raw) ? raw : [raw];
  if (items.length === 0) {
    out.add(path, "the value list is empty");
    return null;
  }
  const values: SigmaScalar[] = [];
  for (const item of items) {
    if (!isScalar(item)) {
      out.add(
        path,
        item === null
          ? "a null value is not supported inside a value list"
          : "values must be strings, numbers or booleans, not maps or lists",
      );
      return null;
    }
    values.push(item);
  }
  return values;
}

function checkModifierValues(
  path: string,
  modifiers: readonly SigmaModifier[],
  values: readonly SigmaScalar[],
  out: Refusals,
): boolean {
  for (const mod of modifiers) {
    if (NUMERIC_MODIFIERS.has(mod) && !values.every((v) => typeof v === "number")) {
      out.add(path, `the ${mod} modifier needs a number to compare against`);
      return false;
    }
    if (mod === "cidr" && !values.every((v) => typeof v === "string" && CIDR_RE.test(v))) {
      out.add(path, "the cidr modifier needs a CIDR range such as 10.0.0.0/8");
      return false;
    }
    if (mod === "re" && !checkRegexValues(path, values, out)) return false;
  }
  return true;
}

function checkRegexValues(path: string, values: readonly SigmaScalar[], out: Refusals): boolean {
  for (const v of values) {
    const pattern = String(v);
    if (pattern.length > SIGMA_MAX_REGEX_LENGTH) {
      out.add(path, `a regular expression is limited to ${SIGMA_MAX_REGEX_LENGTH} characters`);
      return false;
    }
    // Sigma `re` values are RE2 and often open with an inline flag group, `(?i)…`, which the
    // JavaScript RegExp inside checkRegexSafety rejects as an invalid group. Lift the flags out
    // and hand them over separately; RE2's `U` (ungreedy) has no JS twin and is dropped for the
    // safety check only — the pattern itself reaches the endpoint unchanged. RE2's named group
    // spelling `(?P<name>…)` is the same skew (#810): JavaScript names a group `(?<name>…)`, so the
    // `P` is dropped for the check the same way, and the endpoint still gets the original bytes.
    const inline = /^\(\?([imsU]+)\)/.exec(pattern);
    const body = (inline ? pattern.slice(inline[0].length) : pattern).replace(/\(\?P</g, "(?<");
    const flags = inline ? inline[1].replace(/U/g, "") : "";
    const safety = checkRegexSafety(body, flags);
    if (!safety.ok) {
      out.add(
        path,
        `the regular expression is not safe to run: ${safety.reason ?? "it can backtrack without bound"}`,
      );
      return false;
    }
  }
  return true;
}

function readFieldMatch(
  path: string,
  key: string,
  raw: unknown,
  out: Refusals,
  opts: SigmaParseOptions,
): SigmaFieldMatch | null {
  const [field, ...mods] = key.split("|");
  const fieldPath = `${path}.${key}`;
  if (raw === null && opts.allowNull) {
    // `field: null` means "this key is absent". A modifier has nothing to compare against.
    if (mods.length) {
      out.add(fieldPath, "a null value cannot take a modifier; write the field without one");
      return null;
    }
    return { field, modifiers: [], values: [], nullValue: true };
  }
  if (mods.includes("exists") && opts.allowNull) return readExists(fieldPath, field, mods, raw, out);
  const modifiers: SigmaModifier[] = [];
  for (const mod of mods) {
    if ((SIGMA_MODIFIERS as readonly string[]).includes(mod)) modifiers.push(mod as SigmaModifier);
    else {
      out.add(
        fieldPath,
        `the ${mod} modifier is not supported; supported modifiers are ${SIGMA_MODIFIERS.join(", ")}`,
      );
      return null;
    }
  }
  const values = readValues(fieldPath, raw, out);
  if (!values) return null;
  if (!checkModifierValues(fieldPath, modifiers, values, out)) return null;
  return { field, modifiers, values };
}

/** `field|exists: true|false` (#2499): the only modifier on the field, with one boolean. */
function readExists(
  fieldPath: string,
  field: string,
  mods: readonly string[],
  raw: unknown,
  out: Refusals,
): SigmaFieldMatch | null {
  if (mods.length > 1) {
    out.add(fieldPath, "the exists modifier cannot be combined with another modifier");
    return null;
  }
  const text = typeof raw === "string" ? raw.trim().toLowerCase() : undefined;
  const value =
    typeof raw === "boolean" ? raw : text === "true" ? true : text === "false" ? false : undefined;
  if (value === undefined) {
    out.add(fieldPath, "the exists modifier takes true or false");
    return null;
  }
  return { field, modifiers: [], values: [], exists: value };
}

function readFieldMap(path: string, raw: Plain, out: Refusals, opts: SigmaParseOptions): SigmaFieldMatch[] {
  const fields: SigmaFieldMatch[] = [];
  for (const [key, value] of Object.entries(raw)) {
    const match = readFieldMatch(path, key, value, out, opts);
    if (match) fields.push(match);
  }
  return fields;
}

function countValues(raw: unknown): number {
  if (Array.isArray(raw)) return raw.reduce<number>((n, item) => n + countValues(item), 0);
  if (isPlain(raw)) return Object.values(raw).reduce<number>((n, v) => n + countValues(v), 0);
  return 1;
}

// An empty map `{}` matches nothing in Sigma and would compile to `WHERE ()` (#806): refused here,
// before the compiler, so the analyst reads the reason at the selection that carries it.
const NO_FIELDS = "this selection has no fields, so it matches nothing; give it at least one field";

function readSelection(
  name: string,
  raw: unknown,
  out: Refusals,
  opts: SigmaParseOptions,
): SigmaSelection | null {
  const path = `detection.${name}`;
  if (countValues(raw) > SIGMA_MAX_VALUES_PER_SELECTION) {
    out.add(path, `a selection is limited to ${SIGMA_MAX_VALUES_PER_SELECTION} values`);
    return null;
  }
  if (isPlain(raw)) {
    if (Object.keys(raw).length === 0) {
      out.add(path, NO_FIELDS);
      return null;
    }
    return { kind: "map", name, fields: readFieldMap(path, raw, out, opts) };
  }
  if (!Array.isArray(raw) || raw.length === 0) {
    out.add(path, "a selection must be a map of fields, a list of such maps, or a list of keywords");
    return null;
  }
  if (raw.every(isPlain)) {
    // Every entry is read even after an empty one, so the refusal list stays complete.
    const alternatives = raw.map((m, i) => {
      if (Object.keys(m).length > 0) return readFieldMap(path, m, out, opts);
      out.add(`${path}[${i}]`, NO_FIELDS.replace("this selection", "this entry of the selection list"));
      return null;
    });
    if (alternatives.some((a) => a === null)) return null;
    return { kind: "list", name, alternatives: alternatives as SigmaFieldMatch[][] };
  }
  if (raw.every(isScalar)) return { kind: "keywords", name, values: raw };
  out.add(path, "a selection list must not mix field maps with bare values");
  return null;
}

function readDetection(doc: Plain, out: Refusals, opts: SigmaParseOptions): SigmaRule["detection"] | null {
  const raw = doc.detection;
  if (!isPlain(raw)) {
    out.add("detection", "detection is required and must be a map of selections plus a condition");
    return null;
  }
  const { condition, timeframe, ...blocks } = raw;
  if (timeframe !== undefined)
    out.add("detection.timeframe", "a timeframe is not supported; the hunt runs once, without a time window");
  const names = Object.keys(blocks);
  if (names.length > SIGMA_MAX_SELECTIONS) {
    out.add("detection", `a rule is limited to ${SIGMA_MAX_SELECTIONS} selections`);
    return null;
  }
  const selections: SigmaSelection[] = [];
  for (const name of names) {
    const sel = readSelection(name, blocks[name], out, opts);
    if (sel) selections.push(sel);
  }
  if (typeof condition !== "string" || !condition.trim()) {
    out.add("detection.condition", "detection.condition is required and must be one line of text");
    return null;
  }
  const parsed = parseSigmaCondition(condition, names);
  if (!parsed.ok) {
    out.add("detection.condition", parsed.message);
    return null;
  }
  return { selections, condition: parsed.condition };
}

// ── Entry point ───────────────────────────────────────────────────────────────────────────────

/**
 * Parse one Sigma rule. Returns the typed rule, or every reason it cannot be expressed. Pure and
 * deterministic; never throws on input.
 */
export function parseSigmaRule(text: string, opts: SigmaParseOptions = {}): SigmaParseResult {
  const out = new Refusals();
  const doc = readDocument(text, out);
  if (!doc) return { ok: false, refusals: out.list };

  const title = readString(doc, "title", out);
  if (!title?.trim()) out.add("title", "title is required");
  const id = readString(doc, "id", out);
  const level = readString(doc, "level", out);
  const status = readString(doc, "status", out);
  const author = readString(doc, "author", out);
  const date = readString(doc, "date", out);
  const modified = readString(doc, "modified", out);
  const description = readString(doc, "description", out);
  const tags = readTags(doc, out);
  const logsource = readLogsource(doc, out);
  const detection = readDetection(doc, out, opts);

  if (out.list.length || !title || !logsource || !detection) return { ok: false, refusals: out.list };
  return {
    ok: true,
    rule: {
      title,
      ...(id !== undefined ? { id } : {}),
      ...(level !== undefined ? { level } : {}),
      ...(status !== undefined ? { status } : {}),
      ...(author !== undefined ? { author } : {}),
      ...(date !== undefined ? { date } : {}),
      ...(modified !== undefined ? { modified } : {}),
      ...(description !== undefined ? { description } : {}),
      tags,
      mitreTechniques: techniquesFromTags(tags),
      logsource,
      detection,
    },
  };
}
