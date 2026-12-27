// Bounded decoding of web request fields, and the CONTEXTUAL attack shapes that fire on the
// decoded text (#930 item 3). Consulted by the combined-log importer the way secretSpillRules.ts
// is: a per-line signal that raises severity, adds a technique, and forks the aggregation key so
// the evidence survives aggregation.
//
// WHY DECODE. An access log stores the request target as the client sent it, and an attacker sends
// it encoded — `%2e%2e%2f` for `../`, `%3B` for `;`, `%2525` for a percent sign that decodes twice.
// Without decoding, traversal and command injection are invisible even to the spill rules. The
// decoder here is ITERATIVE (up to three layers) and BOUNDED: it never evaluates, never fetches,
// never normalises a path on disk, and never inspects more than MAX_FIELD characters — a field past
// the bound is not decoded at all; the importer reports it as `oversized` instead of silently
// scanning a prefix (a payload placed after a prefix window would otherwise be free).
//
// WHY CONTEXTUAL. Every family requires a STRUCTURE, never a token: `../` followed by a sensitive
// target, a shell separator followed by a tool with an argument or a recon command, `${jndi:` or a
// template expression with an operator, `union select` / `' or 1=1` / a timing call with an
// argument. `/bin/sh/docs`, `?filter=a|b`, `?q=select name from users` and `/docs/sleep(` are the
// benign shapes each rule is tested against. A REST field list (`fields=name|id`) is why the recon
// names split into two tiers: names that are plausible field identifiers fire after a bare pipe
// only with a flag or an absolute path.
//
// THE OUTCOME IS NOT IMPLIED. A match says "this request carried an attack shape"; the HTTP status
// beside it says what the server answered. A 200 does not prove execution and a 500 does not prove
// prevention — the importer states both and calls neither "compromise".
//
// Pure + table-driven + unit-tested. No AI.

import { createHash } from "node:crypto";
import { OPEN_VALUE, openQuotes, shownMatch, type ShownSlot, type Span } from "./webShownMatch.js";
import { cutStart } from "./cutMasked.js";

/** The per-field inspection bound: a field at or under it is decoded and scanned IN FULL. */
export const MAX_FIELD = 65_536;
const MAX_PASSES = 3;
const MATCH_MAX = 512; // the identity form of a match (feeds the aggregation digest); a command is not cut
const EXCERPT_MAX = 60; // the display form of a match

export interface DecodedTarget {
  original: string;
  decoded: string;
  /** How many decoding layers were peeled (0 = nothing was encoded). */
  passes: number;
  /** An invalid or unterminated escape was met and left as-is. */
  malformed: boolean;
}

export interface AttackMatch {
  family: string;
  /**
   * Identity, never displayed raw: the regex match (≤ MATCH_MAX) with the stacked statements beside it, or
   * the whole command chain (see commandStart and COMMAND_REST).
   */
  match: string;
  /** Bounded, control-escaped display form. */
  excerpt: string;
  /** The whole match, control-escaped, and where its matched parts stand: for a narrower cut (#4295). */
  text: string;
  hits: readonly Span[];
}

export interface WebAttackSignal {
  families: string[];
  matches: AttackMatch[];
}

/** Clip a field to MAX_FIELD; `oversized` carries the TRUE length when it was clipped. */
export function clipField(text: string): { text: string; oversized: number | null } {
  return text.length > MAX_FIELD
    ? { text: text.slice(0, MAX_FIELD), oversized: text.length }
    : { text, oversized: null };
}

// C0 controls, DEL and C1 controls become visible `\xNN` tokens: a decoded NUL must never reach a
// description, a report or a prompt as a real byte (it blinds grep and truncates C strings).
export function escapeControlChars(text: string): string {
  return text.replace(/[\x00-\x1f\x7f-\x9f]/g, (c) => `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`);
}

const HEX2 = /^[0-9a-fA-F]{2}$/;
const HEX4 = /^[0-9a-fA-F]{4}$/;

// One decoding pass over one string: `%XX` and `%uXXXX` become their characters; `+` becomes a
// space only when `plusIsSpace` (the query part). An invalid or unterminated escape is copied
// through unchanged and flagged. Byte-wise: multi-byte UTF-8 sequences are assembled after the
// pass, and an invalid sequence becomes replacement characters rather than throwing.
function decodeOnce(
  text: string,
  plusIsSpace: boolean,
): { out: string; changed: boolean; malformed: boolean } {
  const bytes: number[] = [];
  let changed = false;
  let malformed = false;
  const flushText = (s: string): void => {
    for (const b of Buffer.from(s, "utf8")) bytes.push(b);
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "%") {
      if (text[i + 1] === "u" || text[i + 1] === "U") {
        const hex = text.slice(i + 2, i + 6);
        if (HEX4.test(hex)) {
          flushText(String.fromCharCode(parseInt(hex, 16)));
          i += 5;
          changed = true;
          continue;
        }
        malformed = true;
        flushText(c);
        continue;
      }
      const hex = text.slice(i + 1, i + 3);
      if (HEX2.test(hex)) {
        bytes.push(parseInt(hex, 16));
        i += 2;
        changed = true;
        continue;
      }
      malformed = true;
      flushText(c);
      continue;
    }
    if (c === "+" && plusIsSpace) {
      bytes.push(0x20);
      changed = true;
      continue;
    }
    flushText(c);
  }
  return { out: Buffer.from(bytes).toString("utf8"), changed, malformed };
}

/**
 * Peel up to three layers of URL encoding off a request target. The path and the query are decoded
 * separately so `+` means a space only in the query. Pure; never throws on garbage.
 */
export function decodeRequestTarget(text: string): DecodedTarget {
  const q = text.indexOf("?");
  let path = q >= 0 ? text.slice(0, q) : text;
  let query = q >= 0 ? text.slice(q + 1) : null;
  let passes = 0;
  let malformed = false;
  for (let n = 0; n < MAX_PASSES; n++) {
    const p = decodeOnce(path, false);
    // A literal `+` in the query means a space only as the client SENT it — on the first pass. A
    // `+` produced by decoding `%2B` is a plus sign, and turning it into a space on the next pass
    // corrupted `${7%2B7}` into `${7 7}` and hid it from the expression rule.
    const s = query === null ? null : decodeOnce(query, n === 0);
    malformed = malformed || p.malformed || (s?.malformed ?? false);
    if (!p.changed && !(s?.changed ?? false)) break;
    path = p.out;
    if (s) query = s.out;
    passes++;
  }
  return { original: text, decoded: query === null ? path : `${path}?${query}`, passes, malformed };
}

// ───────────── Attack shapes ─────────────
// Every regex is linear: no nested quantifiers over one class, no unbounded `.*` between anchors,
// and every repeat that follows a class is bounded. Where a regex would need a length cap to stay
// linear — "the value before the `;`", "the comment body" — the text is PARSED instead: a URL's
// query is split into values, and SQL comments are removed by a scan, so no cap exists to pad past.

const BT = "`";
// Shell separators inside a query VALUE — including a decoded newline: `foo%0Aid` is `foo` then `id`
// on its own line. `;` is a separator in a value; in a PATH it is matrix syntax and is not scanned.
const SEP = String.raw`(?:;|\|\||&&|\||\r?\n|` + BT + String.raw`|\$\()`;
const STRICT_SEP = String.raw`(?:;|\|\||&&|\r?\n|` + BT + String.raw`|\$\()`; // every separator but a bare pipe
const ARG = String.raw`[^\s;|&"'<>` + BT + String.raw`]{1,200}`; // one argument token, bounded
const PATH_ARG =
  String.raw`(?:[\/\\~]|[A-Za-z]:\\|\.{1,2}[\/\\]|\.\w)[^\s;|&"'<>` + BT + String.raw`]{0,200}`; // a path-shaped argument
const TAIL = String.raw`(?=$|[\s;|&"'` + BT + String.raw`)\x00-\x1f])`; // what may follow a direct command — never `=`
// A shell runs a QUOTED command name too (`;'id'`, `cmd="cat" /etc/passwd`), so every command
// token may be wrapped in one optional quote on each side.
const Q = String.raw`['"]?`;
// A tool may be named by path — `/bin/bash -c`, `C:\Windows\System32\cmd.exe /c` — and the
// canonical User-Agent injection (Shellshock: `() { :; }; /bin/bash -c …`) does exactly that.
const TOOL_PATH = String.raw`(?:[A-Za-z]:)?(?:[\/\\][^\s;|&"'<>` + BT + String.raw`]{0,80})?[\/\\]?`;

// Interpreters and transfer tools fire with ANY argument; file readers (`cat`, `type`) only with a
// path-shaped one — `{"expr":"x|type string"}` is a filter expression, `|type C:\boot.ini` is not.
const TOOLS = String.raw`(?:sh|bash|dash|zsh|cmd(?:\.exe)?|powershell|pwsh|nc|ncat|curl|wget|python\d?|perl|ruby|php)`;
const READERS = String.raw`(?:cat|type|more|head|tail)`;
const FREE_TIER = String.raw`(?:whoami|ifconfig|ipconfig|netstat|tasklist|systeminfo|printenv)`;
const STRICT_TIER = String.raw`(?:hostname|uname|id|ls|dir|pwd|ps|env|set|net|reg)`;
// Query parameters whose NAME says "run this". Their value fires without a separator, but only
// with EXECUTION evidence — a tool with an argument, a recon name that is not a selector word, or
// a command followed by a separator — or when it adds a Windows account (see ACCOUNT_ADD) or changes
// folder in front of a command (see FOLDER_THEN_COMMAND). `?run=php`, `?command=ls&format=json` are
// runtime and listing selectors on ordinary APIs; `?cmd=whoami`, `?cmd=cat /etc/passwd` are web shells.
const EXEC_NAMES = "(?:cmd|exec|execute|command|shell|run|system)";
const EXEC_PARAM = new RegExp(`(?:^|&)${EXEC_NAMES}=`, "gi");
const EXEC_NAME = new RegExp(`^${EXEC_NAMES}$`, "i");

// A command chain, so two chains are two identities (#4232, #4247): from its first command (see
// commandStart) to the next `&name=` (a cache-busting parameter is no new command), at most the longest
// request line Apache takes. Any other `&` joins two commands and stays inside.
const COMMAND_MAX = 8192;
const PARAM_NAME = String.raw`[\w.[\]-]{1,40}`;
const COMMAND_REST = new RegExp(`(?:[^&]|&(?!${PARAM_NAME}=)){0,${COMMAND_MAX}}`, "y");
const PARAM = new RegExp(`(?:^|&)(${PARAM_NAME})=`, "g");

// Sensitive targets a traversal must reach; searched with indexOf, never a regex over the whole
// field (see traversalMatch).
const SENSITIVE_TARGETS = [
  "etc/passwd",
  "etc/shadow",
  "win.ini",
  "boot.ini",
  "web.config",
  ".env",
  ".ssh/",
  "proc/self",
  "id_rsa",
  ".git/",
];
const TRAVERSAL_WINDOW = 160; // how far before the target a `../` may sit
const SEGMENT = /\.\.[\\/]/;

// The rest of a stacked statement, so two statements are two identities (#4217): up to 200 characters,
// ending at `&` (or a cache-busting parameter behind it would make every request its own row) or at a `--`
// comment (tools put random text behind it). It runs over `;`: the statements behind the first one are part
// of the same attack (#4232). Optional, so it never decides whether a rule fires.
const STATEMENT_TAIL = String.raw`(?:[^&-]|-(?!-)){0,200}`;

// A stacked statement that changes the database's structure or its accounts (#4159): a value that was
// closed (a quote, a closing bracket or a digit), then `;`, then the statement with an object word AND a
// name. CREATE TABLE / VIEW / INDEX stay out: too common in ordinary SQL text.
const DDL_NAME = String.raw`["'\[` + BT + String.raw`]?\w`;
const DDL_STATEMENT = [
  String.raw`alter\s{1,8}(?:table|view|index|database|schema|role|user|login|function|procedure|extension|trigger|system)\s{1,8}${DDL_NAME}`,
  String.raw`create\s{1,8}(?:or\s{1,8}replace\s{1,8})?(?:extension|function|procedure|role|user|login)\s{1,8}${DDL_NAME}`,
  String.raw`truncate\s{1,8}table\s{1,8}${DDL_NAME}`,
  String.raw`(?:grant|revoke)\s{1,8}(?:all|select|insert|update|delete|execute|usage|create|alter|control|connect|file|super|dba|\w{1,40}_\w{1,40})\b[^;&]{0,120}?\s(?:on|to|from)\s{1,8}(?:\*|${DDL_NAME})`,
].join("|");
const STACKED_DDL = new RegExp(
  String.raw`["')\]\d]\s{0,8};\s{0,8}(?:${DDL_STATEMENT})${STATEMENT_TAIL}`,
  "i",
);

interface AttackRule {
  family: string;
  re: RegExp;
  /** The match holds the rest of a SQL statement, so it can end inside a quoted value (see excerptOf). */
  statement?: boolean;
}

// Rules that run over the WHOLE decoded text (any field).
const TEXT_RULES: AttackRule[] = [
  // expression: jndi (the match runs to the closing brace so two lookups are two identities), a
  // nested lookup, or a template expression carrying an operator or a call.
  {
    family: "expression",
    re: /\$\{jndi:[^}\s"'<>]{0,200}\}?|\$\{[^}]{0,40}\$\{[^}]{0,200}\}?|(?:\{\{|#\{|\$\{)[^}]{0,80}?(?:[*+\/%-]\s*\d|\w{1,40}\s*\(|T\()[^}]{0,120}\}?/i,
  },
  // sqli: structure, never a lone token; run on the copy with block comments removed.
  // The select list is part of the match, so two different union payloads are two identities.
  { family: "sqli", re: /\bunion\s+(?:all\s+)?select\b[^;"'<>]{0,200}/i },
  { family: "sqli", re: /(?:'|\d)\s{0,8}(?:or|and)\s{1,8}(?:'?\w{1,64}'?\s{0,8}=\s{0,8}'?\w{1,64}'?)/i },
  { family: "sqli", re: /\b(?:or|and)\s{1,8}(?:sleep|benchmark|pg_sleep)\s{0,8}\(\s{0,8}\d/i },
  { family: "sqli", re: /;\s{0,8}waitfor\s{1,8}delay\s{1,8}'/i },
  {
    family: "sqli",
    re: new RegExp(
      String.raw`;\s{0,8}(?:drop|insert|update|delete|exec|xp_cmdshell)\s{1,8}\w${STATEMENT_TAIL}`,
      "i",
    ),
    statement: true,
  },
  // Last of the family: an older rule names the request first, and this statement is joined to its match.
  { family: "sqli", re: STACKED_DDL, statement: true },
];

// Rules that run over the query string of a URL (or the whole User-Agent).
const VALUE_RULES: AttackRule[] = [
  // cmd (a): a separator + an interpreter or transfer tool WITH an argument, or a reader with a path.
  { family: "cmd", re: new RegExp(String.raw`${SEP}\s*${Q}${TOOL_PATH}${TOOLS}${Q}\s+${ARG}`, "i") },
  { family: "cmd", re: new RegExp(String.raw`${SEP}\s*${Q}${READERS}${Q}\s+${PATH_ARG}`, "i") },
  // cmd (b), free tier: a recon command that is not a plausible field name, after any separator.
  { family: "cmd", re: new RegExp(String.raw`${SEP}\s*${Q}${FREE_TIER}${Q}${TAIL}`, "i") },
  // cmd (b), strict tier: bare after every separator but a bare pipe …
  { family: "cmd", re: new RegExp(String.raw`${STRICT_SEP}\s*${Q}${STRICT_TIER}${Q}${TAIL}`, "i") },
  // … and after a bare pipe only with a flag or an absolute path (`fields=name|id` is filter syntax).
  { family: "cmd", re: new RegExp(String.raw`\|\s*${Q}${STRICT_TIER}${Q}\s+(?:-|\/)\S`, "i") },
];

// cmd (c): the value of an exec-named parameter, with execution evidence (see EXEC_PARAM).
const EXEC_VALUE = new RegExp(
  String.raw`^\s*(?:${Q}${TOOL_PATH}${TOOLS}${Q}\s+${ARG}|${Q}${READERS}${Q}\s+${PATH_ARG}|${Q}${FREE_TIER}${Q}${TAIL}|${Q}${STRICT_TIER}${Q}\s+(?:-|\/)\S|${Q}(?:${TOOLS}|${READERS}|${STRICT_TIER})${Q}\s*${SEP})`,
  "i",
);

// An exec-named parameter that adds a Windows account or a group member (#4247). `net user`, `net use` and
// `net user /domain` alone stay out: ordinary APIs take such values.
const ACCOUNT_ADD = new RegExp(
  String.raw`(?:^|[;&|\s])${Q}${TOOL_PATH}net1?(?:\.exe)?${Q}\s+(?:user|localgroup)\b[^;&|]{0,200}?\s\/add\b`,
  "i",
);

// A change of folder and a command behind one `&`, the way the Windows shell joins them (#4257). Only in an
// exec-named parameter and only behind `cd`: elsewhere one `&` is the separator between two parameters.
const FOLDER_THEN_COMMAND = new RegExp(
  String.raw`^(?:cd|chdir)[\s\\/.][^]*?&\s{0,8}(?:${Q}${TOOL_PATH}${TOOLS}${Q}\s+${ARG}|${Q}${READERS}${Q}\s+${PATH_ARG}|${Q}(?:${FREE_TIER}|${STRICT_TIER})${Q}${TAIL})`,
  "i",
);

// A change of folder in front of another command (#4247). It is no attack rule: it only moves the start of a
// command that a rule found.
const FOLDER_CHANGE = new RegExp(String.raw`(?:^|${SEP})\s{0,8}(?:cd|chdir)\s[^;&|]{1,200}${SEP}`, "i");

// Block comments removed by a scan, whatever they contain and however long: `UNION/*a*b*/SELECT`
// is the oldest whitespace bypass there is, and a regex with a bounded body is a bypass with a
// length. An unterminated comment is left in place.
function stripBlockComments(text: string): string {
  let out = "";
  let i = 0;
  for (;;) {
    const open = text.indexOf("/*", i);
    if (open < 0) return out + text.slice(i);
    const close = text.indexOf("*/", open + 2);
    if (close < 0) return out + text.slice(i);
    out += text.slice(i, open) + " ";
    i = close + 2;
  }
}

// traversal: a `../` (or `..\`) segment within TRAVERSAL_WINDOW characters BEFORE a sensitive
// target. A linear scan — indexOf for each target, one bounded window test per hit — because the
// regex form (`(?:\.\.[\\/])+` then a lazy window then the alternation) backtracked for seconds on
// `../` repeated to the field bound.
function traversalMatch(text: string): string | null {
  const lower = text.toLowerCase();
  for (const target of SENSITIVE_TARGETS) {
    let at = lower.indexOf(target);
    while (at >= 0) {
      const from = Math.max(0, at - TRAVERSAL_WINDOW);
      const window = text.slice(from, at);
      const seg = SEGMENT.exec(window);
      if (seg) return text.slice(from + seg.index, at + target.length);
      at = lower.indexOf(target, at + 1);
    }
  }
  return null;
}

/** The command chain that starts at `at`, whole. Blanks in front of it do not use up the length bound. */
function wholeCommand(scope: string, at: number): string {
  COMMAND_REST.lastIndex = at + scope.slice(at).search(/\S|$/);
  return (COMMAND_REST.exec(scope)?.[0] ?? "").trimEnd();
}

/** The command in an exec-named parameter of a query, with execution evidence, or null. */
function execParamCommand(query: string): string | null {
  for (const param of query.matchAll(EXEC_PARAM)) {
    const at = param.index + param[0].length;
    const next = query.indexOf("&", at);
    const command = wholeCommand(query, at);
    if (
      EXEC_VALUE.test(query.slice(at, next < 0 ? undefined : next)) ||
      ACCOUNT_ADD.test(command) ||
      FOLDER_THEN_COMMAND.test(command)
    ) {
      return command;
    }
  }
  return null;
}

/** The query parameter that holds position `index`: its name, and where its value starts. */
function paramAt(query: string, index: number): { name: string; at: number } {
  let found = { name: "", at: 0 };
  for (const p of query.matchAll(PARAM)) {
    const at = p.index + p[0].length;
    if (at > index) break;
    found = { name: p[1], at };
  }
  return found;
}

/**
 * Where the chain that holds the command match `m` starts (#4247). An exec-named parameter is a command from
 * its first character. In any other value the text before the first known command is padding, so the chain
 * starts at the earliest command a rule knows, or at a change of folder. It never starts so far in front of
 * the match that the length bound would cut the match off.
 */
function commandStart(scope: string, m: RegExpExecArray, isUrl: boolean): number {
  const { name, at } = isUrl ? paramAt(scope, m.index) : { name: "", at: 0 };
  const end = m.index + m[0].length;
  const from = Math.max(at, end - COMMAND_MAX);
  if (EXEC_NAME.test(name)) return from === at ? at : m.index;
  const before = scope.slice(from, end);
  return [...VALUE_RULES.map((r) => r.re), FOLDER_CHANGE].reduce(
    (first, re) => Math.min(first, from + (re.exec(before)?.index ?? Infinity)),
    m.index,
  );
}

/** The command chain a query or a User-Agent carries, or null. */
function commandMatch(scope: string, isUrl: boolean): Found | null {
  const named = isUrl ? execParamCommand(scope) : null;
  if (named) return { match: named, hits: [] }; // it starts with the command: no part to keep apart
  for (const rule of VALUE_RULES) {
    const m = rule.re.exec(scope);
    if (!m) continue;
    const from = commandStart(scope, m, isUrl);
    const start = from + scope.slice(from).search(/\S|$/); // as wholeCommand reads it
    const hit: Span = [Math.max(0, m.index - start), m.index + m[0].length - start];
    return { match: wholeCommand(scope, from), hits: [hit] };
  }
  return null;
}

/** A match and, in it, the parts that the rules matched. */
interface Found {
  match: string;
  hits: Span[];
}

/** Matches in one text as one, in the order they stand. They can overlap, or one can hold another. */
function joined(text: string, parts: readonly RegExpExecArray[]): Found {
  let out = "";
  let end = -1;
  const at = new Map<RegExpExecArray, number>();
  for (const part of [...parts].sort((a, b) => a.index - b.index)) {
    const partEnd = part.index + part[0].length;
    if (end >= 0 && part.index > end) out += "…";
    at.set(part, end > part.index ? out.length - (end - part.index) : out.length);
    out += text.slice(Math.max(end, part.index), partEnd);
    end = Math.max(end, partEnd);
  }
  // In the order the rules were given: the rule that fired first is kept first.
  const hits = parts.map((p): Span => [at.get(p) ?? 0, (at.get(p) ?? 0) + p[0].length]);
  return { match: out, hits };
}

/** The match of each stacked-statement rule in a text, without the rule that already matched. */
function statementMatches(sql: string, matched: AttackRule): RegExpExecArray[] {
  return TEXT_RULES.flatMap((rule) => {
    const m = rule.statement && rule !== matched ? rule.re.exec(sql) : null;
    return m ? [m] : [];
  });
}

/**
 * The shown text of a command that fits (a longer one: shownMatch). No part of an encoded block or a
 * password is left where masking for the AI cannot know it, and each quote it leaves open is closed
 * behind a `…` (see excerptOf).
 */
function commandExcerpt(command: string): string {
  const text = escapeControlChars(command);
  const shown = cutStart(text, EXCERPT_MAX);
  // A whole command that ends in `:` is a drive letter (`dir C:`).
  const openValue = OPEN_VALUE.test(shown) && (shown !== text || !shown.endsWith(":"));
  if (!openQuotes(shown) && !openValue) return shown;
  const kept = cutStart(text, EXCERPT_MAX - 3).replace(OPEN_VALUE, "");
  return `${kept}…${openQuotes(kept)}`;
}

/** The quote a statement leaves open, or "". One in front of its `;` closed the value it was injected in. */
function openQuote(statement: string): string {
  let open = "";
  for (const c of statement.slice(statement.indexOf(";") + 1)) {
    if (open ? c === open : c === "'" || c === '"') open = open ? "" : c;
  }
  return open;
}

/**
 * The shown start of a match. A quote that a statement leaves open is closed behind a `…`: masking for the
 * AI reads a quoted password to its closing quote, and would hide the rest of the row with it. For the same
 * reason the shown match never ends in `=` or `:` (see OPEN_VALUE).
 */
function excerptOf(match: string, statement: boolean): string {
  const shown = escapeControlChars(match).slice(0, EXCERPT_MAX);
  if (!statement || (!openQuote(shown) && !OPEN_VALUE.test(shown))) return shown;
  const kept = shown.slice(0, EXCERPT_MAX - 2).replace(OPEN_VALUE, "");
  return `${kept}…${openQuote(kept)}`;
}

/**
 * The attack families a decoded field carries, with each match's identity form and display form,
 * or null. One match per family (the first); every stacked statement beside it is part of that match,
 * or two requests that drop or alter different tables would be one row (#4232, #4247). `isUrl` says the
 * field is a request target or a Referer: the command rules run over its query string only (a `;` in
 * the path is matrix syntax and never scanned), and an exec-named parameter is judged on its own
 * value. A User-Agent is scanned whole.
 */
export function webAttackSignal(text: string, isUrl = true): WebAttackSignal | null {
  if (!text) return null;
  const matches: AttackMatch[] = [];
  const seen = new Set<string>();
  // `keep` bounds the identity form; a command is not cut. `excerpt` is masked text, which is slow to
  // build, so it is built only for a match that fits.
  const push = (
    family: string,
    raw: string,
    excerpt: () => string,
    hits: readonly Span[],
    keep = MATCH_MAX,
  ): void => {
    seen.add(family);
    // A match too long to show keeps its start, what the rules matched and its end (#4295).
    const shown = escapeControlChars(raw);
    const offset = (at: number): number => escapeControlChars(raw.slice(0, at)).length;
    const found = hits.map(([a, b]): Span => [offset(a), offset(b)]);
    const cut = shown.length > EXCERPT_MAX ? shownMatch(shown, found, EXCERPT_MAX) : excerpt();
    matches.push({ family, match: raw.slice(0, keep), excerpt: cut, text: shown, hits: found });
  };
  const traversal = traversalMatch(text);
  if (traversal) {
    const target = SENSITIVE_TARGETS.find((t) => traversal.toLowerCase().endsWith(t)) ?? "";
    push("traversal", traversal, () => excerptOf(traversal, false), [
      [0, 3],
      [traversal.length - target.length, traversal.length],
    ]);
  }
  const sql = stripBlockComments(text);
  for (const rule of TEXT_RULES) {
    if (seen.has(rule.family)) continue;
    const m = rule.re.exec(rule.family === "sqli" ? sql : text);
    if (!m) continue;
    const statements = rule.family === "sqli" ? statementMatches(sql, rule) : [];
    const { match, hits } = joined(rule.family === "sqli" ? sql : text, [m, ...statements]);
    const quoted = rule.statement === true || statements.length > 0;
    push(rule.family, match, () => excerptOf(match.slice(0, MATCH_MAX), quoted), hits);
  }
  // The command rules run over the QUERY of a URL (the path's `;` is matrix syntax) as one string —
  // not per `&`-split value, because `&&` is itself a separator — and over the whole User-Agent.
  const q = text.indexOf("?");
  const scope = isUrl ? (q < 0 ? "" : text.slice(q + 1)) : text;
  const command = commandMatch(scope, isUrl);
  if (command) push("cmd", command.match, () => commandExcerpt(command.match), command.hits, Infinity);
  if (!matches.length) return null;
  matches.sort((a, b) => (a.family < b.family ? -1 : a.family > b.family ? 1 : 0));
  return { families: matches.map((x) => x.family), matches };
}

// ───────────── Whole-request inspection (what the importer calls) ─────────────

/** How many distinct attack payloads one path (one base aggregation key) may keep as their own rows. */
export const MAX_ATTACK_VARIANTS = 64;
const DIGEST_HEX = 16; // 64 bits, the aggKey.ts convention

export interface RequestFields {
  target: string;
  referer: string;
  ua: string;
}

export interface RequestInspection {
  /** Families with the firing field suffixed (`cmd`, `expression@ua`, `oversized@referer`), sorted. */
  families: string[];
  /** The families as displayed: an oversized entry carries its true length and "not inspected". */
  labels: string[];
  /** Display slots, one per firing field: `";cat /etc/passwd"` or `ua:"${jndi:ldap://x"`. */
  slots: string[];
  /** The same slots in parts, for a row with less room (fitShownSlots). */
  shown: ShownSlot[];
  /** 16 hex of a digest over every full match with its field and family — the identity of the evidence. */
  digest: string;
}

const FIELD_ORDER: Array<keyof RequestFields> = ["target", "referer", "ua"];

/**
 * Clip, decode and scan the three attacker-controlled fields of one request line. A field past the
 * bound is NOT decoded or scanned — it fires `oversized@<field>` on its own, so the analyst is told
 * exactly what was not inspected. The target and the Referer are URLs and are decoded; the
 * User-Agent is not URL-encoded and is scanned raw. `fields` is what every later step of the
 * importer must use — the bound is applied here, once, before host, IOC, description or key.
 */
export function inspectRequestFields(raw: RequestFields): {
  inspection: RequestInspection | null;
  fields: RequestFields;
  /** The decoded target and Referer (the clipped text when nothing was encoded) — for the spill rules. */
  decodedTarget: string;
  decodedReferer: string;
} {
  const fields: RequestFields = { target: raw.target, referer: raw.referer, ua: raw.ua };
  const families: string[] = [];
  const labels: string[] = [];
  const slots: string[] = [];
  const shown: ShownSlot[] = [];
  const identity: string[] = [];
  let decodedTarget = raw.target;
  let decodedReferer = raw.referer;
  for (const field of FIELD_ORDER) {
    const clipped = clipField(raw[field]);
    fields[field] = clipped.text;
    const suffix = field === "target" ? "" : `@${field}`;
    if (clipped.oversized !== null) {
      // Named with its field always, and keyed on a length BUCKET so a probe repeated at slightly
      // different lengths is one row, not one row per byte count.
      families.push(`oversized@${field}`);
      labels.push(`oversized@${field} (${clipped.oversized} chars, not inspected)`);
      identity.push(`oversized@${field}:${Math.ceil(clipped.oversized / MAX_FIELD)}`);
      if (field === "target") decodedTarget = clipped.text;
      if (field === "referer") decodedReferer = clipped.text;
      continue;
    }
    const scanned = field === "ua" ? clipped.text : decodeRequestTarget(clipped.text).decoded;
    if (field === "target") decodedTarget = scanned;
    if (field === "referer") decodedReferer = scanned;
    const signal = webAttackSignal(scanned, field !== "ua");
    if (!signal) continue;
    for (const m of signal.matches) {
      families.push(`${m.family}${suffix}`);
      labels.push(`${m.family}${suffix}`);
      identity.push(`${m.family}${suffix}:${m.match.length}:${m.match}`);
    }
    const label = field === "target" ? "" : `${field}:`;
    slots.push(`${label}"${signal.matches.map((m) => m.excerpt).join(" ")}"`);
    shown.push({ label, matches: signal.matches });
  }
  if (!families.length) return { inspection: null, fields, decodedTarget, decodedReferer };
  const order = families
    .map((f, i) => [f, labels[i]] as const)
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const digest = createHash("sha256").update(identity.join(" ")).digest("hex").slice(0, DIGEST_HEX);
  return {
    inspection: { families: order.map((x) => x[0]), labels: order.map((x) => x[1]), slots, shown, digest },
    fields,
    decodedTarget,
    decodedReferer,
  };
}
