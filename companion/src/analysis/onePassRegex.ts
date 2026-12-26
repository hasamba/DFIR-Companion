// Reads a "program ... anything on the line ... action" pattern in one pass over the line (#4227).
//
// As written, the search for `A[^\n]*B` starts again at every A and reads to the line end each time, so
// a line that repeats A costs the square of its length, and with a third part the cube. Only the FIRST
// A on a line matters: whatever a later A can still reach, the first one reaches too. So every part but
// the last is taken once, at its first place on the line, and never given back:
//
//   A[^\n]*B   ->   (?<![^\n])(?=([^\n]*?A))\1[^\n]*B
//
// The line start is `(?<![^\n])` and not `^` with the `m` flag: `^` also starts a line after a bare
// carriage return, where `[^\n]*` does not end one.
//
// Only for patterns written in this code, never for one an analyst or a rule pack supplies. An earlier
// part keeps its first, longest reading, so it must not end in an open repeat that can swallow the next
// part (`A\S+[^\n]*B`). tradecraftRules.test.ts compares both forms of every rule in that table.

import { OneCommandRegExp } from "./oneCommand.js";

/** What a caller needs of a pattern: does it occur in this text? */
export interface TextMatcher {
  test(text: string): boolean;
}

/** An open run: "anything on the line". Both exclude the line feed, `.` every other line end too. */
type AnyOnLine = "[^\\n]" | ".";

// An escape, a character class, or one character.
const TOKEN = /\\[^]|\[(?:\\[^]|[^\]\\])*\]|[^]/g;
const LINE_END = /[\n\r\u2028\u2029]/;
// Escapes that can stand for a line end: \s \n \r \W \D and the numeric or property forms.
const LINE_END_ESCAPE = /^\\[snrWDPpuxc]/;

/** Whether this token of an earlier part can match a line end. A doubt counts as yes. */
function canMatchLineEnd(token: string): boolean {
  if (!token.startsWith("[") || token.length === 1) return LINE_END_ESCAPE.test(token);
  const escapes: string[] = token.match(/\\[^]/g) ?? [];
  if (token.startsWith("[^")) return !escapes.includes("\\s");
  return escapes.some((escape) => LINE_END_ESCAPE.test(escape));
}

interface Alternative {
  /** The text between the open runs, as tokens. One part means there is no open run. */
  parts: string[][];
  runs: AnyOnLine[];
}

/** Splits a pattern at its top-level `|` and, inside each alternative, at its top-level open runs. */
function topLevelAlternatives(source: string): Alternative[] {
  const tokens = source.match(TOKEN) ?? [];
  const alternatives: Alternative[] = [{ parts: [[]], runs: [] }];
  let depth = 0;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (/^\\[1-9k]/.test(token)) throw new Error(`onePassRegex: a back-reference in /${source}/`);
    if (token === "(" && !/^\?(?:[:=!]|<[=!])/.test(tokens.slice(i + 1, i + 4).join("")))
      throw new Error(`onePassRegex: a capture group in /${source}/`);
    if (token === "(") depth++;
    if (token === ")") depth--;
    const current = alternatives[alternatives.length - 1];
    if (depth === 0 && token === "|") {
      alternatives.push({ parts: [[]], runs: [] });
    } else if (
      depth === 0 &&
      (token === "[^\\n]" || token === ".") &&
      tokens[i + 1] === "*" &&
      tokens[i + 2] !== "?"
    ) {
      current.runs.push(token);
      current.parts.push([]);
      i++; // the `*`
    } else {
      current.parts[current.parts.length - 1].push(token);
    }
  }
  return alternatives;
}

/**
 * The same matches as `re`, in time that grows in step with the line length. Returns `re` itself when it
 * has no open run at the top level. Throws, at load, for a pattern it cannot convert safely.
 */
export function onePassRegex(re: RegExp): TextMatcher {
  // Already one pass, and a rebuild from `.source` would lose its one-command scope.
  if (re instanceof OneCommandRegExp) return re;
  const alternatives = topLevelAlternatives(re.source);
  if (alternatives.every(({ runs }) => runs.length === 0)) return re;
  if (/[^imu]/.test(re.flags)) throw new Error(`onePassRegex: a flag other than i, m or u in ${re}`);

  let group = 0;
  const source = alternatives.map(({ parts, runs }) => {
    const texts = parts.map((tokens) => tokens.join(""));
    if (runs.length === 0) return texts[0];
    const any = runs[0];
    if (runs.some((run) => run !== any)) throw new Error(`onePassRegex: ${re} mixes \`.*\` and \`[^\\n]*\``);
    const earlier = texts.slice(0, -1).map((text) => `(?=(${any}*?${text}))\\${++group}`);
    return `(?<!${any})${earlier.join("")}${any}*${texts[texts.length - 1]}`;
  });
  const onePass = new RegExp(source.join("|"), re.flags);

  // An earlier part that can itself reach over a line end has more than one useful place, so a text of
  // several lines keeps the pattern as written.
  const crossesLines = alternatives.some(({ parts }) => parts.slice(0, -1).flat().some(canMatchLineEnd));
  if (!crossesLines) return onePass;
  return { test: (text) => (LINE_END.test(text) ? re : onePass).test(text) };
}
