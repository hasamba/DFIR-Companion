// Value parsing for the keyed one-way secret pass (anonSecretKeys.ts). Hand-written rather than a
// regex: a quoted value with backslash escapes is exactly the shape where overlapping regex
// alternatives backtrack catastrophically, and case text is attacker-influenced. Every scan here
// walks forward once, so the whole pass stays linear.

import { cardEndAfter } from "./anonCardEdges.js";

/** A half-open [start, end) range of text to replace with the secret placeholder. The optional
 *  flag marks a BARE (unquoted) value, which needs a quoted placeholder when it sits in JSON. */
export type Span = [number, number, boolean?];

// Unquoted values in an assignment never carry a secret when they are one of these words. Only a
// BARE value is checked: a quoted "none" can be a real password, so it is always redacted.
const FLAG_VALUE = /^(?:true|false|null|none|yes|no|on|off|-)$/i;

// A bare value ends at whitespace or at the punctuation that closes it in JSON, a query string, a
// key=value log line or a Python repr.
const BARE_STOP = new Set([",", ";", "}", "]", ")", "&", "<", ">", '"', "'"]);
// On a command line, a bare value also ends at shell punctuation.
const SHELL_STOP = new Set([";", "|", "&", ")", "<", ">", '"', "'"]);

function isSpace(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r";
}

function lineEnd(text: string, from: number): number {
  const nl = text.indexOf("\n", from);
  return nl === -1 ? text.length : nl;
}

function backslashesBefore(text: string, at: number, floor: number): number {
  let r = 0;
  while (at - 1 - r >= floor && text[at - 1 - r] === "\\") r += 1;
  return r;
}

/**
 * A quoted value starting at `i`: `"…"`, `'…'`, or the escaped `\"…\"` of JSON nested inside a
 * JSON string. Returns the content span and the index after the closing quote, or null when `i`
 * does not open a quoted value. An unterminated value runs to the end of the line, so a truncated
 * log line still loses its whole secret rather than keeping the tail.
 */
export function readQuoted(text: string, i: number): { span: Span; after: number } | null {
  const escaped = text.startsWith('\\"', i);
  const q = escaped ? '"' : text[i];
  if (!escaped && q !== '"' && q !== "'") return null;
  const start = i + (escaped ? 2 : 1);
  for (let j = start; j < text.length && text[j] !== "\n"; j += 1) {
    if (text[j] !== q) continue;
    const r = backslashesBefore(text, j, start);
    if (!escaped) {
      if (r % 2 === 0) return { span: [start, j], after: j + 1 };
      continue;
    }
    // Inside an escaped string the outer layer turns r backslashes + quote into floor(r/2)
    // backslashes + quote (r odd). The inner value ends when that inner quote is unescaped. An
    // even r is the OUTER string's own closing quote, which ends the value too.
    if (r % 2 === 0) return { span: [start, j - r], after: j - r };
    if (((r - 1) / 2) % 2 === 0) return { span: [start, j - 1], after: j + 1 };
  }
  const end = lineEnd(text, start);
  return { span: [start, end], after: end };
}

export interface QuotedValue {
  span: Span;
  after: number;
  /** The quote of a `''` continuation that never closes (`'a''tail`), when there is one (#3067). */
  dangling?: number;
}

/** How a quoted value is read: `ps` allows the backtick escape (PowerShell grammars only, never
 *  `reg add` or a C# call); `nested` means the command sits inside an outer `"…"` string. */
export interface QuoteMode {
  ps?: boolean;
  nested?: boolean;
  /** false: only the `''` escape (#3047), as a command is walked token by token. */
  escapes?: boolean;
}

function oddBackticks(text: string, at: number, floor: number): boolean {
  let r = 0;
  while (at - 1 - r >= floor && text[at - 1 - r] === "`") r += 1;
  return r % 2 === 1;
}

// Where the value goes on after the quote that closed it at `stop` (`after` is past that quote), or -1.
//   'a''b'      a single-quoted string doubles a quote to escape it (#3047)
//   "a""b"      a double-quoted one does too, except inside an outer quoted string, where `""` is
//               that string's own closing quote (`cmd /c "… /d "pw""`); the JSON form `\"\"` always
//   "a`"b"      a backtick escapes the quote after it (PowerShell only; `` a`` `` is a backtick)
function continuation(
  text: string,
  open: string,
  start: number,
  stop: number,
  after: number,
  mode: QuoteMode,
) {
  if (open === "'") return text[after] === "'" ? after : -1;
  if (mode.escapes === false) return -1;
  if (open === '"' ? text[after] === '"' && !mode.nested : text.startsWith('\\"', after)) return after;
  return mode.ps && oddBackticks(text, stop, start) ? stop : -1;
}

/**
 * A quoted value at `at` read across its escapes (#3047, #3051). A continuation that does not close is
 * not taken, so the closed part before it stays the value. Returns readQuoted's result otherwise.
 */
export function readValueQuoted(text: string, at: number, mode: QuoteMode = {}): QuotedValue | null {
  const q = readQuoted(text, at);
  if (!q || q.after <= q.span[1]) return q;
  const open = text.startsWith('\\"', at) ? '\\"' : text[at];
  let after = q.after;
  let stop = q.span[1];
  let dangling: number | undefined;
  for (let from = continuation(text, open, q.span[0], stop, after, mode); from >= 0;) {
    const next = readQuoted(text, from);
    if (!next || next.after <= next.span[1]) {
      dangling = open === "'" ? from : undefined;
      break;
    }
    after = next.after;
    stop = next.span[1];
    from = continuation(text, open, q.span[0], stop, after, mode);
  }
  return dangling === undefined
    ? { span: [q.span[0], stop], after }
    : { span: [q.span[0], stop], after, dangling };
}

// An encoded-command cue, matched the way anonymize.ts finds the blob it masks (ENC_CMD_RE and
// FROM_B64_RE). A bare value never swallows one (#3005): `password=X|-enc <blob>` would otherwise
// hide the cue with the password, and the blob after it would go out in clear instead of as a CMD
// token. The value still runs up to the cue, so a separator before it is redacted with the secret.
const ENC_CUE_RE = /-(?:e|ec|enc|encodedcommand)\s{1,64}[A-Za-z0-9+/_-]{16}/iy;
const LONG_CUE_RE = /^-enc(?:odedcommand)?\s/i;
const FROM_B64_CUE_RE = /FromBase64String\(\s{0,64}\\?["']/iy; // \" in JSON (#3053)

// `\n`, `\r` or `\t` (an odd run of backslashes before the letter): a JSON escape, not a word (#3060).
function escapeLetterAt(text: string, k: number): boolean {
  if (!/^[nrt]$/.test(text[k] ?? "")) return false;
  let r = 0;
  while (text[k - 1 - r] === "\\") r += 1;
  return r % 2 === 1;
}

export function isEncodedCue(text: string, j: number): boolean {
  const ch = text[j];
  if (ch === "-") {
    // A long cue may follow a letter, as in ENC_CMD_RE; the short -e/-ec keep the word boundary (#3110).
    const long = LONG_CUE_RE.test(text.slice(j, j + 16));
    if (!long && /[A-Za-z]/.test(text[j - 1] ?? "") && !escapeLetterAt(text, j - 1)) return false;
    ENC_CUE_RE.lastIndex = j;
    return ENC_CUE_RE.test(text);
  }
  if (ch !== "F" && ch !== "f") return false;
  FROM_B64_CUE_RE.lastIndex = j;
  return FROM_B64_CUE_RE.test(text);
}

// A registry write after `|`, `;` or `&` (`password=v|sp HKLM:\…`): a bare value never swallows it, or
// the registry pass would miss the command and the value it writes (#3060).
const REG_CMD_CUE_RE =
  /(?:sp|Set-ItemProperty|New-ItemProperty|reg(?:\.exe)?\s+add)\s+(?:-Path\s+)?['"]?(?:HK(?:LM|CU|EY_)|Registry::)/iy;

function isCommandCue(text: string, j: number): boolean {
  if (isEncodedCue(text, j)) return true;
  if (!/^[|;&]$/.test(text[j - 1] ?? "")) return false;
  REG_CMD_CUE_RE.lastIndex = j;
  return REG_CMD_CUE_RE.test(text);
}

/** A bare (unquoted) value starting at `i`, or null when it is empty. */
export function readBare(text: string, i: number, shell = false): Span | null {
  const stop = shell ? SHELL_STOP : BARE_STOP;
  let j = i;
  while (j < text.length && !isSpace(text[j]) && !stop.has(text[j]) && !(j > i && isCommandCue(text, j)))
    j += 1;
  if (j > i) j = cardEndAfter(text, j); // a card cut by the space after its first group (#3117)
  return j > i ? [i, j] : null;
}

export function isFlagValue(text: string, span: Span): boolean {
  return FLAG_VALUE.test(text.slice(span[0], span[1]));
}

export function skipSpaces(text: string, i: number): number {
  let j = i;
  while (j < text.length && (text[j] === " " || text[j] === "\t")) j += 1;
  return j;
}

function skipBlank(text: string, i: number): number {
  let j = i;
  while (j < text.length && isSpace(text[j])) j += 1;
  return j;
}

/**
 * Every scalar VALUE inside the array that starts at `i` (a `[`) under a secret-named key,
 * including values inside nested arrays and objects (object keys are kept). Multi-line
 * (pretty-printed) arrays are walked too. The walk stops when the array closes or when the text
 * stops looking like an array — a scalar not followed by `,` `:` or a closing bracket — so a
 * truncated `tokens: [abc` cannot swallow the log lines after it. Forward-only: linear.
 */
export function readSecretArray(text: string, i: number): { spans: Span[]; after: number } {
  const spans: Span[] = [];
  const stack: string[] = [];
  let j = i;
  let expectKey = false;
  let needSep = false;
  while (j < text.length) {
    j = skipBlank(text, j);
    const ch = text[j];
    if (ch === "[" || ch === "{") {
      if (needSep) break;
      stack.push(ch);
      expectKey = ch === "{";
      j += 1;
      continue;
    }
    if (ch === "]" || ch === "}") {
      stack.pop();
      j += 1;
      if (!stack.length) return { spans, after: j };
      expectKey = false;
      needSep = true;
      continue;
    }
    if (ch === "," || ch === ":") {
      expectKey = ch === "," && stack[stack.length - 1] === "{";
      needSep = false;
      j += 1;
      continue;
    }
    if (needSep || ch === undefined) break;
    const quoted = readValueQuoted(text, j);
    const span = quoted ? quoted.span : readBare(text, j);
    if (!span) break;
    if (!expectKey && (quoted || !isFlagValue(text, span)))
      spans.push(quoted ? span : [span[0], span[1], true]);
    j = quoted ? quoted.after : span[1];
    needSep = true;
  }
  return { spans, after: j };
}
