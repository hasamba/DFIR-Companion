// The literal text a regex pattern spells (#4388): `\x41`, `\u0041`, `\u{41}` and one-letter classes
// such as `[A]` hide a value from a reader of the source text. `reliable` is false when the pattern
// uses anything that could still hide one.

export interface PatternText {
  text: string;
  reliable: boolean;
}

interface Piece extends PatternText {
  length: number;
}

const piece = (text: string, length: number, reliable = true): Piece => ({ text, length, reliable });

function escapePiece(pattern: string, at: number): Piece {
  const rest = pattern.slice(at + 1);
  const code = /^(?:x([0-9a-f]{2})|u\{([0-9a-f]{1,6})\}|u([0-9a-f]{4}))/i.exec(rest);
  if (code) {
    const point = Number.parseInt(code[1] ?? code[2] ?? code[3], 16);
    return point <= 0x10ffff
      ? piece(String.fromCodePoint(point), code[0].length + 1)
      : piece(" ", code[0].length + 1, false);
  }
  const next = rest[0] ?? "";
  if (next === "b") return piece("", 2);
  if (/[ntrfv]/.test(next)) return piece(" ", 2);
  return /[a-z0-9]/i.test(next) ? piece(" ", 2, false) : piece(next, 2);
}

/** `[A]` and `[\x41]` spell one letter; any other class could be several. */
function classPiece(pattern: string, at: number): Piece {
  let end = at + 1;
  while (end < pattern.length && pattern[end] !== "]") end += pattern[end] === "\\" ? 2 : 1;
  const inner = pattern.slice(at + 1, end);
  const length = end - at + 1;
  if (inner.startsWith("\\")) {
    const one = escapePiece(inner, 0);
    if (one.length === inner.length && one.reliable) return piece(one.text, length);
  }
  return inner.length === 1 && inner !== "^" ? piece(inner, length) : piece(" ", length, false);
}

function nextPiece(pattern: string, at: number): Piece {
  const char = pattern[at];
  if (char === "\\") return escapePiece(pattern, at);
  if (char === "[") return classPiece(pattern, at);
  if (char === "^" || char === "$") return piece("", 1);
  if (char === "|") return piece(" ", 1);
  if (char === "{") {
    const end = pattern.indexOf("}", at);
    return piece("", end === -1 ? 1 : end - at + 1, false);
  }
  if (char === "*" || char === "+" || char === "?") return piece("", 1, false);
  if (char === "." || char === "(" || char === ")") return piece(" ", 1, false);
  return piece(char, 1);
}

export function readPattern(pattern: string): PatternText {
  let text = "";
  let reliable = true;
  for (let at = 0; at < pattern.length;) {
    const next = nextPiece(pattern, at);
    text += next.text;
    reliable &&= next.reliable;
    at += next.length;
  }
  return { text, reliable };
}
