// Tokenizer of the hunt query language, split out of huntQueryParser.ts (#4388).
import type { HuntQueryErrorShape } from "./huntQueryTypes.js";

export type TokenKind =
  | "word"
  | "string"
  | "number"
  | "parameter"
  | "regex"
  | "operator"
  | "lparen"
  | "rparen"
  | "pipe"
  | "comma"
  | "eof";

export interface Token {
  kind: TokenKind;
  value: string;
  offset: number;
  line: number;
  column: number;
  length: number;
  flags?: string;
}

export class HuntQuerySyntaxError extends Error implements HuntQueryErrorShape {
  readonly name = "HuntQuerySyntaxError";

  constructor(
    readonly code: string,
    message: string,
    readonly line: number,
    readonly column: number,
    readonly length: number,
    readonly expected: string[] = [],
    readonly suggestions: string[] = [],
  ) {
    super(message);
  }

  toJSON(): HuntQueryErrorShape {
    return {
      code: this.code,
      message: this.message,
      line: this.line,
      column: this.column,
      length: this.length,
      ...(this.expected.length ? { expected: [...this.expected] } : {}),
      ...(this.suggestions.length ? { suggestions: [...this.suggestions] } : {}),
    };
  }
}

// location() runs for EVERY token (and on error paths), so re-slicing and re-splitting the whole
// prefix per call made tokenize O(n²) in the newline count — a full-length multi-line query cost
// ~1s of synchronous CPU. The newline offsets are computed once per query text (a one-slot memo:
// tokenize and the error paths all pass the same string) and binary-searched per lookup.
let newlineMemoText = "";
let newlineMemoOffsets: readonly number[] = [];

function newlineOffsets(text: string): readonly number[] {
  if (text !== newlineMemoText) {
    const offsets: number[] = [];
    for (let at = text.indexOf("\n"); at !== -1; at = text.indexOf("\n", at + 1)) offsets.push(at);
    newlineMemoText = text;
    newlineMemoOffsets = offsets;
  }
  return newlineMemoOffsets;
}

function location(
  text: string,
  offset: number,
): {
  line: number;
  column: number;
} {
  const newlines = newlineOffsets(text);
  // Count of newlines strictly before `offset` — found by binary search. The line is that count
  // plus one; the column counts from the character after the last such newline (or from 0).
  let low = 0;
  let high = newlines.length;
  while (low < high) {
    const mid = (low + high) >> 1;
    if (newlines[mid] < offset) low = mid + 1;
    else high = mid;
  }
  const lineStart = low === 0 ? 0 : newlines[low - 1] + 1;
  return { line: low + 1, column: offset - lineStart + 1 };
}

export function syntaxError(
  text: string,
  offset: number,
  length: number,
  code: string,
  message: string,
  expected: string[] = [],
  suggestions: string[] = [],
): HuntQuerySyntaxError {
  const at = location(text, offset);
  return new HuntQuerySyntaxError(
    code,
    message,
    at.line,
    at.column,
    Math.max(1, length),
    expected,
    suggestions,
  );
}

// A backslash is dropped only before a quote or another backslash (#4396). Before anything else it is
// text: analysts paste Windows paths, and `\temp`, `\ntds.dit` or `\rundll32.exe` must not lose it.
function decodeQuoted(text: string, start: number): { value: string; end: number } {
  const quote = text[start];
  let value = "";
  for (let index = start + 1; index < text.length; index++) {
    const char = text[index];
    if (char === quote) return { value, end: index + 1 };
    if (char === "\\" && ["\\", '"', "'"].includes(text[index + 1])) {
      index++;
      value += text[index];
    } else {
      value += char;
    }
  }
  throw syntaxError(
    text,
    start,
    1,
    "unterminated_string",
    "Quoted value is not terminated. If the value ends with a backslash, type that backslash twice.",
    [quote],
  );
}

function decodeRegex(text: string, start: number): { value: string; flags: string; end: number } {
  let value = "";
  let escaped = false;
  let index = start + 1;
  for (; index < text.length; index++) {
    const char = text[index];
    if (!escaped && char === "/") break;
    value += char;
    escaped = !escaped && char === "\\";
    if (char !== "\\") escaped = false;
  }
  if (index >= text.length) {
    throw syntaxError(text, start, 1, "unterminated_regex", "Regular expression is not terminated", ["/"]);
  }
  index++;
  const flagsStart = index;
  while (/[A-Za-z]/.test(text[index] ?? "")) index++;
  return {
    value,
    flags: text.slice(flagsStart, index),
    end: index,
  };
}

export function tokenize(text: string): Token[] {
  const tokens: Token[] = [];
  let index = 0;
  const push = (kind: TokenKind, value: string, start: number, end: number, flags?: string): void => {
    const at = location(text, start);
    tokens.push({
      kind,
      value,
      offset: start,
      line: at.line,
      column: at.column,
      length: Math.max(1, end - start),
      ...(flags ? { flags } : {}),
    });
  };

  while (index < text.length) {
    if (/\s/.test(text[index])) {
      index++;
      continue;
    }
    const start = index;
    const char = text[index];
    if (char === "'" || char === '"') {
      const quoted = decodeQuoted(text, start);
      push("string", quoted.value, start, quoted.end);
      index = quoted.end;
      continue;
    }
    if (char === "/") {
      const regex = decodeRegex(text, start);
      push("regex", regex.value, start, regex.end, regex.flags);
      index = regex.end;
      continue;
    }
    if (char === "$") {
      index++;
      while (/[A-Za-z0-9_]/.test(text[index] ?? "")) index++;
      const name = text.slice(start + 1, index);
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
        throw syntaxError(
          text,
          start,
          index - start,
          "invalid_parameter",
          "Parameter names use $name syntax",
          ["$name"],
        );
      }
      push("parameter", name, start, index);
      continue;
    }
    const punctuation: Partial<Record<string, TokenKind>> = {
      "(": "lparen",
      ")": "rparen",
      "|": "pipe",
      ",": "comma",
    };
    const punctuationKind = punctuation[char];
    if (punctuationKind) {
      push(punctuationKind, char, start, start + 1);
      index++;
      continue;
    }
    const paired = text.slice(index, index + 2);
    if ([">=", "<=", "!=", "=~", "!~"].includes(paired)) {
      push("operator", paired, start, start + 2);
      index += 2;
      continue;
    }
    if (["=", ">", "<"].includes(char)) {
      push("operator", char, start, start + 1);
      index++;
      continue;
    }
    while (
      index < text.length &&
      !/\s/.test(text[index]) &&
      !["(", ")", "|", ",", "=", "!", ">", "<", "/", "$", '"', "'"].includes(text[index])
    ) {
      index++;
    }
    if (index === start) {
      throw syntaxError(
        text,
        start,
        1,
        "unexpected_character",
        `Unexpected character ${JSON.stringify(char)}`,
      );
    }
    const value = text.slice(start, index);
    push(/^-?(?:\d+\.?\d*|\.\d+)$/.test(value) ? "number" : "word", value, start, index);
  }
  const at = location(text, text.length);
  tokens.push({
    kind: "eof",
    value: "",
    offset: text.length,
    line: at.line,
    column: at.column,
    length: 1,
  });
  return tokens;
}
