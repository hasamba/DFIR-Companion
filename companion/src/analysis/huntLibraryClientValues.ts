// Values that look specific to one client, in text bound for the shared hunt library (#4388).
// Deterministic, no AI. Known values come from evidence, so they are matched with indexOf and are
// never built into a RegExp.
import { isIP } from "node:net";
import { learnableAccounts } from "./accountExtract.js";
import { parseCidr } from "./anonPatterns.js";
import {
  INTERNAL_TLDS,
  isInternalIp,
  isInternalIpv6,
  isMaskableIpv4,
  isNoiseAccount,
  type CustomEntity,
  type KnownEntities,
} from "./anonymize.js";

export type HuntMarkKind = "host" | "user" | "domain" | "address" | "case-id" | "client-name" | "pattern";

/** Control and formatting characters: invisible, so they can split a value a reader still sees whole. */
export const HIDDEN_CHARACTERS = /(?![\n\r\t])[\p{Cc}\p{Cf}]/u;
const HIDDEN_ALL = new RegExp(HIDDEN_CHARACTERS.source, "gu");

/** The text that is scanned, shown and stored: all three must be the same one. */
export const withoutHidden = (text: string): string => text.replace(HIDDEN_ALL, "");

export interface ValueHit {
  at: number;
  text: string;
  kind: HuntMarkKind;
  reason: string;
  /** false for a public address or domain: usually the attacker's, so marked but not ticked. */
  client: boolean;
}

export interface KnownTerm {
  value: string;
  kind: HuntMarkKind;
}

export interface HuntKnownValues {
  terms: KnownTerm[];
  wildcards: string[];
  cidrs: string[];
}

const MIN_TERM_LENGTH = 3;
const KNOWN_REASON = "known to this case";

function categoryKind(category: CustomEntity["category"]): HuntMarkKind {
  if (category === "HOST") return "host";
  if (category === "USER" || category === "EMAIL") return "user";
  if (category === "DOMAIN") return "domain";
  if (category === "IP") return "address";
  return "client-name";
}

export function huntKnownValues(input: {
  known: KnownEntities;
  custom: readonly CustomEntity[];
  extraHosts: readonly string[];
  extraUsers: readonly string[];
  caseId: string;
}): HuntKnownValues {
  const { known, custom } = input;
  const of = (values: readonly string[], kind: HuntMarkKind) => values.map((value) => ({ value, kind }));
  // An external address the masker learned is usually the attacker's: the shape rule marks it.
  // What the analyst typed in the case's own list is always the client's.
  const entities = custom.filter((entity) => entity.match || entity.analyst || entity.category !== "EXTIP");
  const exact = entities.filter((entity) => !entity.match);
  const patterns = entities.filter((entity) => entity.match === "pattern").map((entity) => entity.value);
  const terms = [
    ...of(known.hosts, "host"),
    ...of(known.accounts, "user"),
    ...of(known.usernames ?? [], "user"),
    ...of(known.internalDomains, "domain"),
    ...of(input.extraHosts, "client-name"),
    ...of(input.extraUsers, "user"),
    ...of([input.caseId], "case-id"),
    ...exact.map((entity) => ({ value: entity.value, kind: categoryKind(entity.category) })),
  ];
  return {
    terms: terms
      .map((term) => ({ ...term, value: withoutHidden(term.value) }))
      .filter((term) => term.value.trim().length >= MIN_TERM_LENGTH),
    wildcards: patterns.filter((value) => value.includes("*")),
    cidrs: patterns.filter((value) => !value.includes("*")),
  };
}

const WORD = /[a-z0-9]/;

function bounded(lower: string, at: number, term: string): boolean {
  const before = lower[at - 1] ?? "";
  const after = lower[at + term.length] ?? "";
  if (WORD.test(term[0]) && WORD.test(before)) return false;
  return !(WORD.test(term[term.length - 1]) && WORD.test(after));
}

function knownHits(text: string, known: HuntKnownValues): ValueHit[] {
  const lower = text.toLowerCase();
  const hits: ValueHit[] = [];
  for (const term of known.terms) {
    const needle = term.value.trim().toLowerCase();
    for (let at = lower.indexOf(needle); at !== -1; at = lower.indexOf(needle, at + 1)) {
      if (!bounded(lower, at, needle)) continue;
      const found = text.slice(at, at + needle.length);
      hits.push({ at, text: found, kind: term.kind, reason: KNOWN_REASON, client: true });
    }
  }
  return hits;
}

function wildcardMatches(lower: string, pattern: string): boolean {
  let from = 0;
  return pattern
    .toLowerCase()
    .split("*")
    .filter(Boolean)
    .every((part) => {
      const at = lower.indexOf(part, from);
      from = at + part.length;
      return at !== -1;
    });
}

const ipv4Number = (ip: string): number => ip.split(".").reduce((sum, part) => sum * 256 + Number(part), 0);

function inCidr(ip: string, cidr: string): boolean {
  const range = parseCidr(cidr);
  if (typeof range === "string" || range.family !== 4 || isIP(ip) !== 4) return false;
  const size = 2 ** (32 - range.prefix);
  return Math.floor(ipv4Number(ip) / size) === Math.floor(ipv4Number(range.addr) / size);
}

function patternHits(text: string, known: HuntKnownValues): ValueHit[] {
  const lower = text.toLowerCase();
  const reason = "matches a masking pattern of this case";
  const whole = known.wildcards.some((pattern) => wildcardMatches(lower, pattern));
  const hits: ValueHit[] = whole ? [{ at: 0, text, kind: "client-name", reason, client: true }] : [];
  for (const match of text.matchAll(/\d{1,3}(?:\.\d{1,3}){3}/g)) {
    if (!known.cidrs.some((cidr) => inCidr(match[0], cidr))) continue;
    hits.push({ at: match.index, text: match[0], kind: "address", reason, client: true });
  }
  return hits;
}

interface Shape {
  pattern: RegExp;
  read: (match: RegExpMatchArray) => Omit<ValueHit, "at" | "text"> | null;
}

const internal = (kind: HuntMarkKind, reason: string) => ({ kind, reason, client: true });
const external = (kind: HuntMarkKind, reason: string) => ({ kind, reason, client: false });

function addressHit(ip: string): Omit<ValueHit, "at" | "text"> | null {
  const family = isIP(ip);
  if (family === 4 ? isInternalIp(ip) : family === 6 && isInternalIpv6(ip)) {
    return internal("address", "internal address");
  }
  if (family === 6 || (family === 4 && isMaskableIpv4(ip))) return external("address", "public address");
  return null;
}

const SHARED_PROFILES: ReadonlySet<string> = new Set(["public", "default", "all users", "default user"]);
const INTERNAL_NAME = new RegExp(
  `\\b(?:[a-z0-9-]{1,63}\\.){1,10}(?:${[...INTERNAL_TLDS].join("|")})\\b(?![.-]?[a-z0-9])`,
  "gi",
);

const SHAPES: readonly Shape[] = [
  { pattern: /(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])/g, read: (m) => addressHit(m[0]) },
  { pattern: /[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}/gi, read: (m) => addressHit(m[0]) },
  {
    pattern: /[a-z0-9._%+-]{1,64}@(?:[a-z0-9-]{1,63}\.){1,10}[a-z]{2,24}/gi,
    read: () => internal("user", "email address"),
  },
  {
    pattern: /(?<=[a-z]:\\users\\)[^\\"'*?<>|/]{1,64}/gi,
    read: (m) => (SHARED_PROFILES.has(m[0].toLowerCase()) ? null : internal("user", "user profile folder")),
  },
  { pattern: /S-1-5-21(?:-\d{1,10}){3,4}/gi, read: () => internal("user", "Windows account identifier") },
  { pattern: INTERNAL_NAME, read: () => internal("host", "name on an internal suffix") },
  {
    pattern:
      /\b(?:[a-z0-9-]{1,63}\.){1,10}(?:com|net|org|io|ru|cn|info|biz|co|uk|de|il|xyz|top|example|me|us|eu)\b/gi,
    read: () => external("domain", "public domain"),
  },
];

function shapeHits(text: string): ValueHit[] {
  const hits = SHAPES.flatMap((shape) =>
    [...text.matchAll(shape.pattern)].flatMap((match): ValueHit[] => {
      const read = shape.read(match);
      return read ? [{ at: match.index, text: match[0], ...read }] : [];
    }),
  );
  for (const account of learnableAccounts(text)) {
    const at = isNoiseAccount(account) ? -1 : text.indexOf(account);
    if (at !== -1) hits.push({ at, text: account, ...internal("user", "account name") });
  }
  return hits;
}

/** One hit per stretch of text: a client value wins over a public one, then the longest wins. */
function withoutOverlaps(hits: readonly ValueHit[]): ValueHit[] {
  const ranked = [...hits].sort(
    (a, b) => Number(b.client) - Number(a.client) || b.text.length - a.text.length || a.at - b.at,
  );
  const kept: ValueHit[] = [];
  for (const hit of ranked) {
    const clash = kept.some((k) => hit.at < k.at + k.text.length && k.at < hit.at + hit.text.length);
    if (!clash) kept.push(hit);
  }
  return kept.sort((a, b) => a.at - b.at);
}

export function findClientValues(text: string, known: HuntKnownValues): ValueHit[] {
  return withoutOverlaps([...knownHits(text, known), ...patternHits(text, known), ...shapeHits(text)]);
}

const FIELD_RULES: readonly (readonly [RegExp, HuntMarkKind])[] = [
  [/^(?:host\.name|(?:source|destination)\.hostname)$/, "host"],
  [/^(?:user\.(?:name|id)|(?:actor|subject|object|target)\.(?:name|id)|cloud\.principal_id)$/, "user"],
  [/^mailbox\.(?:sender|recipient)$/, "user"],
  [/^(?:user|actor|subject|object|target)\.domain$/, "domain"],
  [/^(?:actor|subject|object|target)\.address$/, "address"],
  [/^cloud\.(?:tenant|account_id|recipient_account_id|resource)$/, "client-name"],
  [/^(?:id|related\.finding_id|evidence\.screenshot|session\.id)$/, "case-id"],
  [/^authentication\.(?:credential_id|issuer|session_id)$/, "case-id"],
];

// Principals every Windows or Linux machine has: they name no client.
const GENERIC_VALUES: ReadonlySet<string> = new Set([
  "",
  "-",
  "system",
  "local service",
  "network service",
  "root",
  "anonymous logon",
]);

/** A field that names a client thing makes its whole value a client value. */
export function fieldHit(field: string, value: string): ValueHit | null {
  if (GENERIC_VALUES.has(value.trim().toLowerCase())) return null;
  const rule = FIELD_RULES.find(([pattern]) => pattern.test(field));
  if (!rule) return null;
  return { at: 0, text: value, kind: rule[1], reason: `value of ${field}`, client: true };
}
