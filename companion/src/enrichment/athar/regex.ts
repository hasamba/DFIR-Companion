// RE2 → JavaScript regex translation for Athar `re` values and `extract` patterns (#3168).
//
// Athar rules are written in RE2 (spec §6): case-sensitive as written, `(?i)` at the start for a
// case-insensitive pattern, `(?P<name>…)` named groups and scoped `(?i:…)` groups. Node 22's RegExp
// has none of the three, so they are rewritten; anything else RE2-specific is refused rather than
// guessed. Every translated pattern also passes the repo's ReDoS check (regexSafety.ts): the rule
// text is trusted, the input (a Shodan banner) is attacker-controlled.

import { checkRegexSafety } from "../../analysis/regexSafety.js";

export type TranslateResult = { ok: true; regex: RegExp } | { ok: false; reason: string };

const MAX_RE_LENGTH = 1000;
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

// Rewrite the body (after any leading flag group). `ciStack` tracks scoped (?i:…) groups.
function rewrite(src: string): Scan {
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
      if (n === "A") out += "^";
      else if (n === "z") out += "$";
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
    out += ci() && cased(c) ? `[${bothCases(c)}]` : c;
  }
  return { out };
}

function readClass(src: string, start: number, ci: boolean): { text: string; next: number; error?: string } {
  let i = start + 1;
  let text = "[";
  if (src[i] === "^") {
    text += "^";
    i++;
  }
  let first = true;
  for (; i < src.length; i++) {
    const c = src[i];
    if (c === "]" && !first) return { text: text + "]", next: i + 1 };
    first = false;
    if (c === "\\") {
      const n = src[i + 1];
      if (n === undefined) break;
      i++;
      if (/[A-Za-z0-9]/.test(n)) text += `\\${n}`;
      else text += classChar(n);
      continue;
    }
    if (c === "[" && src[i + 1] === ":") return { text, next: i, error: "POSIX classes are not supported" };
    if (c === "-" && ci && text.length > 1 && src[i + 1] !== "]")
      return { text, next: i, error: "a range inside a case-insensitive group is not supported" };
    // A plain `-` stays a range operator; every other character is a literal.
    if (c === "-") text += c;
    else text += ci && cased(c) ? bothCases(c) : classChar(c);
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
  const scanned = rewrite(body);
  if (scanned.error) return { ok: false, reason: scanned.error };
  const safety = checkRegexSafety(scanned.out, `${flags}u`);
  if (!safety.ok) return { ok: false, reason: safety.reason ?? "unsafe regular expression" };
  try {
    return { ok: true, regex: new RegExp(scanned.out, `${flags}u`) };
  } catch (err) {
    return { ok: false, reason: (err as Error).message };
  }
}
