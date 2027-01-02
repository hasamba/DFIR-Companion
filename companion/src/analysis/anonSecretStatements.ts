// Passwords in PowerShell parameters and in database statements (#4256): -Password <value>, the text
// given to ConvertTo-SecureString, CREATE USER ... IDENTIFIED BY '<value>'. Part of the one-way secret
// pass (anonSecrets.ts). `PASSWORD = '<value>'` is read as a key (anonSecretKeys.ts).
//
// Every scan goes on behind the value it found, so no text is read again: case text is
// attacker-influenced.
//
// PURE — no I/O.

import { readBare, type Span, readValueQuoted } from "./anonSecretValues.js";
import { isQuoted, quoteAt, replaceSpans, wordsAt } from "./anonSecretWords.js";

// ---- PowerShell

// Not a variable, an expression, a splat, a placeholder or the next parameter.
const PS_PASSWORD = /(?<![\w-])-(?:password|passwd|pwd|pass)(?::[ \t]{0,16}|[ \t]{1,16})(?![-($@[\s])/gi;
const SECURE_STRING = /\bConvertTo-SecureString\b/gi;
const PIPED_SECURE_STRING =
  /(?<=(["']))(?!\1)[^"'\n]{1,256}(?=\1[ \t]{0,8}\|[ \t]{0,8}ConvertTo-SecureString\b)/gi;
const MAX_SECURE_STRING_WORDS = 8;

function parameterPasswords(text: string): Span[] {
  const re = new RegExp(PS_PASSWORD.source, PS_PASSWORD.flags);
  const spans: Span[] = [];
  for (let m = re.exec(text); m; m = re.exec(text)) {
    const at = re.lastIndex;
    const quoted = readValueQuoted(text, at);
    const span = quoted ? quoted.span : readBare(text, at, true);
    if (!span) continue;
    spans.push([span[0], span[1]]);
    re.lastIndex = Math.max(at, quoted ? quoted.after : span[1]);
  }
  return spans;
}

/** The text argument of the ConvertTo-SecureString that ends at `at`, or null for a variable or none. */
function secureStringArgument(text: string, at: number): { span: Span; after: number } | null {
  let skip = false;
  let read = 0;
  for (const word of wordsAt(text, at)) {
    const value = text.slice(word.start, word.end);
    if (++read > MAX_SECURE_STRING_WORDS) return null;
    if (skip) {
      skip = false;
      continue;
    }
    if (isQuoted(word)) return { span: [word.start, word.end], after: word.after };
    if (value.startsWith("-")) {
      skip = /^-(?:key|securekey)$/i.test(value);
      continue;
    }
    if (/^[$(]/.test(value)) return null;
    let end = word.end;
    while (end > word.start && text[end - 1] === ")") end -= 1;
    return { span: [word.start, end], after: word.after };
  }
  return null;
}

function secureStrings(text: string): Span[] {
  const re = new RegExp(SECURE_STRING.source, SECURE_STRING.flags);
  const spans: Span[] = [];
  for (let m = re.exec(text); m; m = re.exec(text)) {
    const found = secureStringArgument(text, re.lastIndex);
    if (!found) continue;
    spans.push(found.span);
    re.lastIndex = Math.max(re.lastIndex, found.after);
  }
  return spans;
}

function redactPowerShell(text: string, placeholder: string): string {
  const out = replaceSpans(text, parameterPasswords(text), placeholder);
  if (!/ConvertTo-SecureString/i.test(out)) return out;
  const piped = out.replace(PIPED_SECURE_STRING, () => placeholder);
  return replaceSpans(piped, secureStrings(piped), placeholder);
}

// ---- SQL

// The clauses count only in a statement about an account: "identified by the analyst" is a sentence.
const ACCOUNT_STATEMENT = /\b(?:(?:CREATE|ALTER)\s+(?:USER|ROLE|LOGIN)|GRANT)\b/gi;
const PASSWORD_CLAUSE =
  /\bIDENTIFIED\s+(?:WITH\s+\S{1,64}\s+)?(?:BY|AS)\s+(?:PASSWORD\s+)?|\bPASSWORD(?:\s*=\s*|\s+)(?:N(?=\\?['"]))?(?=\\?['"])/i;
const PASSWORD_CALL = /\bPASSWORD\s*\(\s*N?(?=\\?['"])/gi;
/** How far behind the statement's start, or behind the value before, a clause is looked for. */
const CLAUSE_REACH = 400;
const MAX_CLAUSES = 20;
const MAX_BARE_VALUE = 256;

/** The literal behind the quote at `i`. One that was cut before its end stops at a space. */
function literalAt(text: string, i: number, quote: string): Span {
  const start = i + quote.length;
  for (let j = start; j < text.length && text[j] !== "\n" && text[j] !== "…"; j += 1) {
    if (!text.startsWith(quote, j)) continue;
    if (quote.length === 1 && text[j + 1] === quote)
      j += 1; // '' stands for one quote
    else return [start, j];
  }
  const rest = /^[^\s"…]*/.exec(text.slice(start, start + MAX_BARE_VALUE))?.[0] ?? "";
  return [start, start + rest.length];
}

function bareValueAt(text: string, i: number): Span | null {
  const value = /^[^\s;,)"'\\&…]+/.exec(text.slice(i, i + MAX_BARE_VALUE))?.[0];
  return value && !/^(?:random$|\[REDA)/i.test(value) ? [i, i + value.length] : null;
}

/** The passwords of the statement that goes on at `at`. */
function statementPasswords(text: string, at: number): Span[] {
  const spans: Span[] = [];
  let from = at;
  while (spans.length < MAX_CLAUSES) {
    const clause = PASSWORD_CLAUSE.exec(text.slice(from, from + CLAUSE_REACH).split(";", 1)[0]);
    if (!clause) break;
    const i = from + clause.index + clause[0].length;
    const quote = quoteAt(text, i);
    const bare = /^identified/i.test(clause[0]);
    const span = quote ? literalAt(text, i, quote) : bare ? bareValueAt(text, i) : null;
    if (!span) break;
    spans.push(span);
    from = span[1] + 1;
  }
  return spans;
}

function redactSql(text: string, placeholder: string): string {
  if (!/password|identified/i.test(text)) return text;
  const re = new RegExp(ACCOUNT_STATEMENT.source, ACCOUNT_STATEMENT.flags);
  const spans: Span[] = [];
  for (let m = re.exec(text); m; m = re.exec(text)) {
    const found = statementPasswords(text, re.lastIndex);
    spans.push(...found);
    re.lastIndex = found[found.length - 1]?.[1] ?? re.lastIndex;
  }
  const out = replaceSpans(text, spans, placeholder);
  const calls = Array.from(out.matchAll(PASSWORD_CALL), (m): Span => {
    const i = m.index + m[0].length;
    return literalAt(out, i, quoteAt(out, i));
  });
  return replaceSpans(out, calls, placeholder);
}

/** Redact the password in PowerShell parameters and database statements; the rest stays. */
export function redactStatementPasswords(text: string, placeholder: string): string {
  return redactSql(redactPowerShell(text, placeholder), placeholder);
}

// A configuration file keeps the password as element text or as the value beside its key:
// `<add key="Password" value="…" />` (web.config), `<AdministratorPassword><Value>…</Value>` (unattend.xml).
// The lengths are bounded, so a long run of "<" stays linear.
// The end of the value: the closing markup, or where an importer's length limit cut the row.
const XML_VALUE_END = '(?=[<"]|#[0-9a-f]{16}(?![0-9a-f])|…|$)';
const XML_KEYED_VALUE = new RegExp(
  `(<add\\s{1,8}key="[\\w.:-]{0,64}(?:password|passwd|pwd)"\\s{1,8}value=")([^"<>\\r\\n]{1,256}?)${XML_VALUE_END}`,
  "gi",
);
const XML_PASSWORD_VALUE = new RegExp(
  `(<\\w{0,32}Password>\\s{0,32}<Value>)([^<\\r\\n]{1,256}?)(?=<|#[0-9a-f]{16}(?![0-9a-f])|…|$)`,
  "gi",
);

export function redactXmlPasswords(text: string, placeholder: string): string {
  if (!text.includes("<")) return text;
  return [XML_KEYED_VALUE, XML_PASSWORD_VALUE].reduce(
    (out, re) => out.replace(re, (_m, before: string) => `${before}${placeholder}`),
    text,
  );
}
