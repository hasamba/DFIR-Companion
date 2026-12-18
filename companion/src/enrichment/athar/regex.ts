// RE2 → JavaScript regex translation for Athar `re` values and `extract` patterns (#3168).
//
// Athar rules are written in RE2 (spec §6): case-sensitive as written, `(?i)` at the start for a
// case-insensitive pattern, `(?P<name>…)` named groups and scoped `(?i:…)` groups. Node 22's RegExp
// has none of the three, so they are rewritten (and `\A` / `\z` become text anchors that ignore
// `(?m)`, as in RE2). JS and RE2 also disagree on line ends and whitespace, so `.` becomes `[^\n]`
// (unless `(?s)`), `\s` / `\S` become RE2's ASCII set `[\t\n\f\r ]`, and under `(?m)` `^` / `$`
// see only `\n` as a line end (#3852). Lookbehind, which RE2 lacks, and anything else RE2-specific
// is refused rather than guessed. Every translated pattern also passes the repo's ReDoS check (regexSafety.ts): the rule
// text is trusted, the input (a Shodan banner) is attacker-controlled.

import { checkRegexSafety } from "../../analysis/regexSafety.js";

export type TranslateResult = { ok: true; regex: RegExp } | { ok: false; reason: string };

const MAX_RE_LENGTH = 1000;
// The translation is longer than the source: each letter in a scoped (?i:…) group becomes a
// four-character class such as [aA]. The shared ReDoS check caps user-typed patterns at 512, which
// the upstream ARTEX brand pattern passes once expanded (#3405). The source stays capped at
// MAX_RE_LENGTH above; this bounds only the expansion of it, and every structural check still runs.
const MAX_TRANSLATED_LENGTH = 4 * MAX_RE_LENGTH;
// RE2's ASCII POSIX classes (only valid inside a bracket expression), as JS class members under `u`.
const POSIX_CLASSES: Readonly<Record<string, string>> = {
  alnum: "0-9A-Za-z",
  alpha: "A-Za-z",
  ascii: "\\x00-\\x7F",
  blank: "\\t ",
  cntrl: "\\x00-\\x1F\\x7F",
  digit: "0-9",
  graph: "!-~",
  lower: "a-z",
  print: " -~",
  punct: "!-\\/:-@\\[-\\x60\\{-~",
  space: "\\t\\n\\v\\f\\r ",
  upper: "A-Z",
  word: "0-9A-Za-z_",
  xdigit: "0-9A-Fa-f",
};
// RE2's `\s` (ASCII only; JS's is the Unicode White_Space set), as JS class members.
const RE2_SPACE = "\\t\\n\\f\\r ";
// Start / end of a line under (?m), where RE2 sees only `\n` as a line end (JS also takes `\r`,
// U+2028 and U+2029).
const LINE_START = "(?:(?<![\\s\\S])|(?<=\\n))";
const LINE_END = "(?:(?![\\s\\S])|(?=\\n))";
// Characters JS's `u` mode accepts after a backslash outside a class (the syntax characters).
const SYNTAX = new Set([..."^$\\.*+?()[]{}|/"]);

function cased(c: string): boolean {
  return c.toLowerCase() !== c.toUpperCase() && c.toLowerCase().length === 1 && c.toUpperCase().length === 1;
}

function bothCases(c: string): string {
  return c.toLowerCase() + c.toUpperCase();
}

/** Escape one LITERAL character for use inside a JS `[...]` class under `u`. */
function classChar(c: string): string {
  return SYNTAX.has(c) || c === "-" ? `\\${c}` : c;
}

interface Scan {
  out: string;
  error?: string;
}

/** Outside a class: RE2's meaning of `.`, `^` and `$` under the leading flags, or undefined. */
function rewriteMeta(c: string, flags: string): string | undefined {
  if (c === "." && !flags.includes("s")) return "[^\\n]";
  if (!flags.includes("m")) return undefined;
  if (c === "^") return LINE_START;
  if (c === "$") return LINE_END;
  return undefined;
}

// Rewrite the body (after any leading flag group). `ciStack` tracks scoped (?i:…) groups.
function rewrite(src: string, flags: string): Scan {
  let out = "";
  const ciStack: boolean[] = [];
  const ci = (): boolean => ciStack.includes(true);
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "\\") {
      const n = src[i + 1];
      if (n === undefined) return { out, error: "trailing backslash" };
      i++;
      if (n === "Q" || n === "C") return { out, error: `\\${n} is not supported` };
      // RE2's \A / \z anchor the whole text whatever the flags; JS ^ / $ turn into line
      // anchors under (?m), so emit flag-independent lookarounds instead (#3800).
      if (n === "A") out += "(?<![\\s\\S])";
      else if (n === "z") out += "(?![\\s\\S])";
      else if (n === "s") out += `[${RE2_SPACE}]`;
      else if (n === "S") out += `[^${RE2_SPACE}]`;
      else if (n === "p" || n === "P") {
        // RE2's one-letter Unicode class `\pL` needs braces in JS.
        if (src[i + 1] === "{") out += `\\${n}`;
        else {
          out += `\\${n}{${src[i + 1] ?? ""}}`;
          i++;
        }
      } else if (/[A-Za-z0-9]/.test(n)) out += `\\${n}`;
      else out += SYNTAX.has(n) ? `\\${n}` : n;
      continue;
    }
    if (c === "[") {
      const end = readClass(src, i, ci());
      if (end.error) return { out, error: end.error };
      out += end.text;
      i = end.next - 1;
      continue;
    }
    if (c === "(") {
      if (src.startsWith("(?P<", i)) {
        out += "(?<";
        i += 3;
        ciStack.push(false);
        continue;
      }
      if (src.startsWith("(?i:", i)) {
        out += "(?:";
        i += 3;
        ciStack.push(true);
        continue;
      }
      if (src.startsWith("(?<=", i) || src.startsWith("(?<!", i))
        return { out, error: `lookbehind at offset ${i} is not supported` };
      if (src.startsWith("(?:", i) || src.startsWith("(?<", i) || src[i + 1] !== "?") {
        ciStack.push(false);
        out += c;
        continue;
      }
      return { out, error: `inline flag group at offset ${i} is not supported` };
    }
    if (c === ")") {
      ciStack.pop();
      out += c;
      continue;
    }
    const meta = rewriteMeta(c, flags);
    if (meta !== undefined) out += meta;
    else out += ci() && cased(c) ? `[${bothCases(c)}]` : c;
  }
  return { out };
}

/**
 * One `[:name:]` member at `start` inside a bracket expression, as JS class members. `end` is the
 * index of its closing `]`. Negated (`[:^name:]`) and unknown names are refused, and so are
 * `upper`/`lower` inside a scoped (?i:…) group, where RE2 would fold them to both cases.
 */
function posixClass(
  src: string,
  start: number,
  ci: boolean,
): { members: string; end: number; error?: undefined } | { error: string } {
  const m = /^\[:(\^?)([a-z]+):\]/.exec(src.slice(start, start + 12));
  if (!m) return { error: "malformed POSIX class" };
  const members = POSIX_CLASSES[m[2]];
  if (m[1] || !Object.hasOwn(POSIX_CLASSES, m[2]) || members === undefined)
    return { error: `POSIX class [:${m[1]}${m[2]}:] is not supported` };
  if (ci && (m[2] === "upper" || m[2] === "lower"))
    return { error: "a case POSIX class inside a case-insensitive group is not supported" };
  return { members, end: start + m[0].length - 1 };
}

/**
 * Length of the RE2 escape starting at `src[i]` (a backslash), and whether it names one character
 * (`\n`, `\x61`, `\012`, `\-`) rather than a class (`\d`, `\pL`, `\p{Greek}`). Mirrors Go's
 * regexp/syntax, so a range `lo-hi` is tracked across a whole escape token.
 */
function escapeToken(src: string, i: number): { length: number; single: boolean } {
  const n = src[i + 1];
  if (n === "x") {
    if (src[i + 2] === "{") {
      const close = src.indexOf("}", i + 3);
      return { length: close < 0 ? 2 : close - i + 1, single: true };
    }
    return { length: 2 + (/^[0-9A-Fa-f]{2}/.test(src.slice(i + 2)) ? 2 : 0), single: true };
  }
  if (/[0-7]/.test(n)) {
    const digits = /^[0-7]{1,3}/.exec(src.slice(i + 1))?.[0] ?? n;
    return { length: 1 + digits.length, single: true };
  }
  if (n === "p" || n === "P") {
    if (src[i + 2] === "{") {
      const close = src.indexOf("}", i + 3);
      return { length: close < 0 ? 2 : close - i + 1, single: false };
    }
    return { length: src[i + 2] === undefined ? 2 : 3, single: false };
  }
  return { length: 2, single: !/[dDsSwW]/.test(n) };
}

function readClass(src: string, start: number, ci: boolean): { text: string; next: number; error?: string } {
  let i = start + 1;
  let text = "[";
  if (src[i] === "^") {
    text += "^";
    i++;
  }
  let first = true;
  // RE2 reads `lo-hi` as one item: after a `-` that follows a lone character, the next character is
  // the range end, read as one character — a `[` there is a literal, never the start of `[:name:]`.
  let loneChar = false;
  let rangeHi = false;
  for (; i < src.length; i++) {
    const c = src[i];
    if (c === "]" && !first) return { text: text + "]", next: i + 1 };
    first = false;
    const isHi: boolean = rangeHi;
    const prevLone: boolean = loneChar;
    rangeHi = false;
    loneChar = false;
    if (c === "\\") {
      const n = src[i + 1];
      if (n === undefined) break;
      const esc = escapeToken(src, i);
      // A negated set cannot nest inside a JS class, so `\S` there is refused.
      if (n === "S") return { text, next: i, error: "\\S inside a character class is not supported" };
      if (n === "s") {
        text += RE2_SPACE;
        i++;
        // Expanded, the trailing space would start a JS range; RE2 reads this `-` as a literal.
        if (src[i + 1] === "-" && src[i + 2] !== "]") {
          text += "\\-";
          i++;
        }
        continue;
      }
      if (/[A-Za-z0-9]/.test(n)) text += `\\${n}`;
      else text += classChar(n);
      // The rest of a multi-character escape (`\x61`, `\012`, `\p{Greek}`) is copied as before.
      for (const t of src.slice(i + 2, i + esc.length)) text += ci && cased(t) ? bothCases(t) : classChar(t);
      i += esc.length - 1;
      loneChar = esc.single && !isHi;
      continue;
    }
    if (c === "[" && src[i + 1] === ":" && !isHi) {
      const posix = posixClass(src, i, ci);
      if (posix.error !== undefined) return { text, next: i, error: posix.error };
      text += posix.members;
      i = posix.end;
      // RE2 reads a `-` right after a named class as a literal; copied bare it would start a JS range.
      if (src[i + 1] === "-") {
        text += "\\-";
        i++;
      }
      continue;
    }
    if (c === "-" && ci && text.length > 1 && src[i + 1] !== "]")
      return { text, next: i, error: "a range inside a case-insensitive group is not supported" };
    // A plain `-` stays a range operator; every other character is a literal.
    if (c === "-") {
      text += c;
      rangeHi = !isHi && prevLone && src[i + 1] !== "]";
      loneChar = !isHi && !rangeHi;
    } else {
      text += ci && cased(c) ? bothCases(c) : classChar(c);
      loneChar = !isHi;
    }
  }
  return { text, next: i, error: "unterminated character class" };
}

/** Translate an RE2 pattern to a compiled, ReDoS-checked JS RegExp. */
export function translateRe2(pattern: string): TranslateResult {
  if (pattern.length > MAX_RE_LENGTH) return { ok: false, reason: "pattern is too long" };
  let flags = "";
  let body = pattern;
  const lead = /^\(\?([ims]+)\)/.exec(body);
  if (lead) {
    flags = [...new Set(lead[1])].join("");
    body = body.slice(lead[0].length);
  }
  const scanned = rewrite(body, flags);
  if (scanned.error) return { ok: false, reason: scanned.error };
  const safety = checkRegexSafety(scanned.out, `${flags}u`, MAX_TRANSLATED_LENGTH);
  if (!safety.ok) return { ok: false, reason: safety.reason ?? "unsafe regular expression" };
  try {
    return { ok: true, regex: new RegExp(scanned.out, `${flags}u`) };
  } catch (err) {
    return { ok: false, reason: (err as Error).message };
  }
}
