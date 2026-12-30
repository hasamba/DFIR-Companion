// The review of a saved hunt before it goes to the library, and the replacement of client values by
// $variables (#4388). A replacement never changes what the query matches: see assertSameQuery.
import { huntExpressions, parseHuntQueryWithLiterals } from "./huntQueryParser.js";
import {
  fieldHit,
  findClientValues,
  type HuntKnownValues,
  type HuntMarkKind,
  type KnownTerm,
  type ValueHit,
} from "./huntLibraryClientValues.js";
import { readPattern } from "./huntLibraryPattern.js";
import type {
  HuntExpression,
  HuntParameters,
  HuntParameterValue,
  HuntPredicate,
  HuntQueryLiteral,
  HuntValue,
  ParsedHuntQuery,
} from "./huntQueryTypes.js";

export const MAX_HUNT_MARKS = 200;
export const VARIABLE_NAME_RE = /^[A-Za-z_]\w{0,63}$/;
const REFUSED_NAMES: ReadonlySet<string> = new Set(["__proto__", "constructor", "prototype"]);

export interface HuntMark {
  where: "query" | "variable" | "name" | "description";
  /** Offsets of the whole literal in the query (`where: "query"`), else of the value in its text. */
  start: number;
  end: number;
  variable?: string;
  text: string;
  kind: HuntMarkKind;
  reason: string;
  client: boolean;
  /** The value is the whole literal, so a $variable can stand for it. */
  canBeVariable: boolean;
  /** The value is inside a longer text that a $variable can stand for as a whole. */
  canReplaceWhole: boolean;
  preticked: boolean;
  suggestedName: string;
}

export interface HuntReviewVariable {
  name: string;
  value: HuntParameterValue;
  client: boolean;
}

export interface HuntReviewInput {
  query: string;
  name: string;
  description: string;
  parameters: HuntParameters;
}

export interface HuntReview {
  marks: HuntMark[];
  tooManyMarks: boolean;
  variables: HuntReviewVariable[];
}

export interface HuntPick {
  start: number;
  varName: string;
}

export interface HuntLibraryVariable {
  name: string;
  default: HuntParameterValue;
}

export class HuntRewriteError extends Error {
  readonly name = "HuntRewriteError";
}

const BASE_NAMES: Record<HuntMarkKind, string> = {
  host: "host",
  user: "user",
  domain: "domain",
  address: "address",
  "case-id": "id",
  "client-name": "client",
  pattern: "value",
};

/** A pattern's escaping backslashes hide `\.` and `\\` from the value rules. */
const unescapePattern = (pattern: string): string => pattern.replace(/\\([^A-Za-z0-9])/g, "$1");

type Scalar = string | number;
const isScalar = (value: HuntValue): value is Scalar =>
  typeof value === "string" || typeof value === "number";

/** A number keeps its matches as a $variable only when the text typed for it is the text in the query. */
function replaceable(query: string, literal: HuntQueryLiteral): boolean {
  if (literal.isPattern || !isScalar(literal.value)) return false;
  return (
    typeof literal.value === "string" || query.slice(literal.start, literal.end) === String(literal.value)
  );
}

function markOf(hit: ValueHit, at: Pick<HuntMark, "where" | "start" | "end" | "variable">): HuntMark {
  const { kind, reason, client, text } = hit;
  return {
    ...at,
    text,
    kind,
    reason,
    client,
    canBeVariable: false,
    canReplaceWhole: false,
    preticked: false,
    suggestedName: BASE_NAMES[kind],
  };
}

const CHECK_REASON = "check this pattern";

/** A pattern is read both as written and as the text its escapes spell. */
function patternHits(field: string, pattern: string, known: HuntKnownValues): ValueHit[] {
  const { text, reliable } = readPattern(pattern);
  const byField = fieldHit(field, text);
  const found = byField
    ? [byField]
    : [...findClientValues(text, known), ...findClientValues(unescapePattern(pattern), known)];
  const hits = [...new Map(found.map((hit) => [hit.text.toLowerCase(), hit])).values()];
  if (reliable) return hits;
  return [...hits, { at: 0, text: pattern, kind: "pattern", reason: CHECK_REASON, client: true }];
}

function literalMarks(query: string, literal: HuntQueryLiteral, known: HuntKnownValues): HuntMark[] {
  if (!isScalar(literal.value)) return [];
  const value = String(literal.value);
  const byField = literal.isPattern ? null : fieldHit(literal.field, value);
  const hits = literal.isPattern
    ? patternHits(literal.field, value, known)
    : byField
      ? [byField]
      : findClientValues(value, known);
  const open = replaceable(query, literal);
  return hits.map((hit) => {
    const mark = markOf(hit, { where: "query", start: literal.start, end: literal.end });
    const whole = hit.text.length === value.length;
    return {
      ...mark,
      canBeVariable: open && whole,
      canReplaceWhole: open && !whole,
      preticked: open && whole && hit.client,
    };
  });
}

function textMarks(
  where: "name" | "description" | "query",
  text: string,
  offset: number,
  known: HuntKnownValues,
): HuntMark[] {
  return findClientValues(text, known).map((hit) =>
    markOf(hit, { where, start: offset + hit.at, end: offset + hit.at + hit.text.length }),
  );
}

function predicates(expression: HuntExpression): HuntPredicate[] {
  if (expression.kind === "boolean") return [...predicates(expression.left), ...predicates(expression.right)];
  return expression.kind === "not" ? predicates(expression.operand) : [expression];
}

/** The fields each $variable is compared with, in every step and `without` filter. */
function variableFields(parsed: ParsedHuntQuery): Map<string, string[]> {
  const fields = new Map<string, string[]>();
  for (const predicate of huntExpressions(parsed).flatMap(predicates)) {
    for (const value of [predicate.value, predicate.upper]) {
      if (value === null || typeof value !== "object") continue;
      fields.set(value.name, [...(fields.get(value.name) ?? []), predicate.field]);
    }
  }
  return fields;
}

function variableMarks(name: string, value: string, fields: string[], known: HuntKnownValues): HuntMark[] {
  const byField = fields.map((field) => fieldHit(field, value)).find((hit) => hit !== null);
  const hits = byField ? [byField] : findClientValues(value, known);
  return hits.map((hit) => markOf(hit, { where: "variable", start: 0, end: 0, variable: name }));
}

/** Text the query holds outside a literal: variable names and `sort` columns. */
function looseMarks(query: string, parsed: ParsedHuntQuery, known: HuntKnownValues): HuntMark[] {
  const sorts = parsed.pipeline.flatMap((stage) => (stage.kind === "sort" ? [stage.field] : []));
  return [...parsed.parameters.map((name) => `$${name}`), ...sorts].flatMap((word) =>
    textMarks("query", word, Math.max(0, query.indexOf(word)), known),
  );
}

interface NamedValue {
  fields: readonly string[];
  value: HuntValue;
}

/** A value a field names is a client value wherever else it appears in the hunt. */
function fieldTerms(named: readonly NamedValue[]): KnownTerm[] {
  return named.flatMap(({ fields, value }) => {
    if (typeof value !== "string") return [];
    const hit = fields.map((field) => fieldHit(field, value)).find((h) => h !== null);
    return hit ? [{ value, kind: hit.kind }] : [];
  });
}

/** What the hunt's own values name, including the account inside an address or a DOMAIN\\user. */
function markTerms(marks: readonly HuntMark[]): KnownTerm[] {
  return marks
    .filter((mark) => mark.client && mark.kind !== "pattern")
    .flatMap(({ text, kind }) => {
      const account = kind === "user" ? /^([^@\\]+)@|\\([^\\]+)$/.exec(text) : null;
      const part = account?.[1] ?? account?.[2];
      return [{ value: text, kind }, ...(part ? [{ value: part, kind }] : [])];
    });
}

function withTerms(known: HuntKnownValues, terms: readonly KnownTerm[]): HuntKnownValues {
  return { ...known, terms: [...known.terms, ...terms.filter((term) => term.value.trim().length >= 3)] };
}

/** The parsed hunt with every word the review looks for: the case's, then the hunt's own. */
function gather(input: HuntReviewInput, caseValues: HuntKnownValues) {
  const { parsed, literals } = parseHuntQueryWithLiterals(input.query);
  const fields = variableFields(parsed);
  const saved = parsed.parameters.map((name) => ({
    name,
    value: Object.prototype.hasOwnProperty.call(input.parameters, name) ? input.parameters[name] : null,
  }));
  const named: NamedValue[] = [
    ...literals.map(({ field, value, isPattern }) => {
      const read = isPattern ? readPattern(String(value)) : null;
      return { fields: [field], value: read ? (read.reliable ? read.text : null) : value };
    }),
    ...saved.map(({ name, value }) => ({ fields: fields.get(name) ?? [], value })),
  ];
  const byField = withTerms(caseValues, fieldTerms(named));
  const valueMarks = (known: HuntKnownValues) =>
    saved.flatMap(({ name, value }) =>
      value === null ? [] : variableMarks(name, String(value), fields.get(name) ?? [], known),
    );
  const first = [
    ...literals.flatMap((literal) => literalMarks(input.query, literal, byField)),
    ...valueMarks(byField),
  ];
  const known = withTerms(byField, markTerms(first));
  return { parsed, literals, saved, known, valueMarks: valueMarks(known) };
}

/** Every word the review of this hunt treats as a client value. */
export function huntVocabulary(input: HuntReviewInput, caseValues: HuntKnownValues): HuntKnownValues {
  return gather(input, caseValues).known;
}

const SUGGESTED_NAME = /^(?:host|user|domain|address|id|client|value)(?:_\d+)?$/;

/** A variable name is published too. `_` stands where a host name has `-` or `.`. */
export function namesClientValue(name: string, vocabulary: HuntKnownValues): boolean {
  if (SUGGESTED_NAME.test(name)) return false;
  return [name, name.replace(/_/g, "-"), name.replace(/_/g, ".")].some((spelling) =>
    findClientValues(spelling, vocabulary).some((hit) => hit.client),
  );
}

/** `host`, `host_2`, …: one name per value, never one the query already uses. */
function nameSuggester(existing: readonly string[]): (base: string, key: string) => string {
  const taken = new Set(existing);
  const given = new Map<string, string>();
  return (base, key) => {
    const known = given.get(key);
    if (known) return known;
    let name = base;
    for (let n = 2; taken.has(name); n++) name = `${base}_${n}`;
    taken.add(name);
    given.set(key, name);
    return name;
  };
}

/** The literal's typed value: `"bob"` and `bob` are one value, `"7"` and `7` are two. */
function valueKey(source: string): string {
  if (/^["']/.test(source)) return `s:${source.slice(1, -1)}`;
  return /^-?[\d.]+$/.test(source) ? `n:${source}` : `s:${source}`;
}

function withSuggestedNames(
  marks: readonly HuntMark[],
  query: string,
  existing: readonly string[],
): HuntMark[] {
  const suggest = nameSuggester(existing);
  const byStart = new Map<number, string>();
  return marks.map((mark) => {
    if (mark.where !== "query" || !(mark.canBeVariable || mark.canReplaceWhole)) return mark;
    const source = query.slice(mark.start, mark.end);
    const name = byStart.get(mark.start) ?? suggest(mark.suggestedName, valueKey(source));
    byStart.set(mark.start, name);
    return { ...mark, suggestedName: name };
  });
}

export function reviewHunt(input: HuntReviewInput, caseValues: HuntKnownValues): HuntReview {
  const { parsed, literals, saved, known, valueMarks } = gather(input, caseValues);
  const marks = [
    ...literals.flatMap((literal) => literalMarks(input.query, literal, known)),
    ...looseMarks(input.query, parsed, known),
    ...valueMarks,
    ...textMarks("name", input.name, 0, known),
    ...textMarks("description", input.description, 0, known),
  ];
  const clientVariables = new Set(valueMarks.filter((mark) => mark.client).map((mark) => mark.variable));
  return {
    marks: withSuggestedNames(marks.slice(0, MAX_HUNT_MARKS), input.query, parsed.parameters),
    tooManyMarks: marks.length > MAX_HUNT_MARKS,
    variables: saved.map((variable) => ({ ...variable, client: clientVariables.has(variable.name) })),
  };
}

function checkName(name: string, existing: readonly string[]): void {
  if (!VARIABLE_NAME_RE.test(name) || REFUSED_NAMES.has(name)) {
    throw new HuntRewriteError(`${JSON.stringify(name)} is not a variable name`);
  }
  if (existing.includes(name)) throw new HuntRewriteError(`$${name} is already in the query`);
}

/** The replaced literals, with one value per new variable name. */
function pickedLiterals(
  query: string,
  literals: readonly HuntQueryLiteral[],
  existing: readonly string[],
  picks: readonly HuntPick[],
): { literal: HuntQueryLiteral; name: string }[] {
  const values = new Map<string, HuntValue>();
  const starts = new Map(picks.map((pick) => [pick.start, pick.varName]));
  return [...starts].map(([start, name]) => {
    const literal = literals.find((candidate) => candidate.start === start);
    if (!literal || !replaceable(query, literal)) {
      throw new HuntRewriteError("That value cannot be a variable. Preview the hunt again.");
    }
    checkName(name, existing);
    if (values.has(name) && values.get(name) !== literal.value) {
      throw new HuntRewriteError(`$${name} is given to two different values`);
    }
    values.set(name, literal.value);
    return { literal, name };
  });
}

function substituted(query: string, picked: readonly { literal: HuntQueryLiteral; name: string }[]): string {
  return [...picked]
    .sort((a, b) => b.literal.start - a.literal.start)
    .reduce((text, { literal, name }) => {
      const rest = text.slice(literal.end);
      // `"a"and` must not become `$hostand`.
      const gap = /^\w/.test(rest) ? " " : "";
      return `${text.slice(0, literal.start)}$${name}${gap}${rest}`;
    }, query);
}

function restored(node: unknown, values: ReadonlyMap<string, HuntValue>): unknown {
  if (Array.isArray(node)) return node.map((item) => restored(item, values));
  if (node === null || typeof node !== "object") return node;
  const record = node as Record<string, unknown>;
  if (record.kind === "parameter" && values.has(record.name as string))
    return values.get(record.name as string);
  return Object.fromEntries(Object.entries(record).map(([key, value]) => [key, restored(value, values)]));
}

const shape = ({ text: _text, parameters: _parameters, ...rest }: ParsedHuntQuery): object => rest;

/** Putting the old values back into the new query must give the original query. */
function assertSameQuery(
  original: ParsedHuntQuery,
  rewritten: ParsedHuntQuery,
  values: ReadonlyMap<string, HuntValue>,
): void {
  const names = [...new Set([...original.parameters, ...values.keys()])].sort();
  const same =
    JSON.stringify(restored(shape(rewritten), values)) === JSON.stringify(shape(original)) &&
    JSON.stringify(rewritten.parameters) === JSON.stringify(names);
  if (!same) throw new HuntRewriteError("A variable there would change what the query matches.");
}

export function replaceWithVariables(
  query: string,
  picks: readonly HuntPick[],
): { query: string; added: string[] } {
  const { parsed, literals } = parseHuntQueryWithLiterals(query);
  const picked = pickedLiterals(query, literals, parsed.parameters, picks);
  const text = substituted(query, picked);
  const values = new Map<string, HuntValue>(picked.map(({ literal, name }) => [name, literal.value]));
  assertSameQuery(parsed, parseHuntQueryWithLiterals(text).parsed, values);
  return { query: text, added: [...values.keys()] };
}

/** The library's variables: a replaced or client value is never kept as a default. */
export function libraryVariables(
  review: HuntReview,
  added: readonly string[],
  keepDefaults: readonly string[],
): HuntLibraryVariable[] {
  const kept = review.variables.map(({ name, value, client }) => ({
    name,
    default: !client && keepDefaults.includes(name) ? value : null,
  }));
  return [...kept, ...added.map((name) => ({ name, default: null }))].sort((a, b) =>
    a.name.localeCompare(b.name),
  );
}

export const markKey = (mark: HuntMark): string =>
  `${mark.where}:${mark.start}:${mark.variable ?? ""}:${mark.text}`;

/** Client values that would reach the library and that the analyst has not been shown. */
export function unseenMarks(
  review: HuntReview,
  picks: readonly HuntPick[],
  acknowledged: readonly string[],
): HuntMark[] {
  const replaced = new Set(picks.map((pick) => pick.start));
  const seen = new Set(acknowledged);
  return review.marks.filter((mark) => {
    if (!mark.client || mark.where === "variable") return false;
    if (mark.where === "query" && replaced.has(mark.start)) return false;
    return !seen.has(markKey(mark));
  });
}
