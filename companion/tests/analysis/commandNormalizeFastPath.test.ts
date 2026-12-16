// #3676: normalizeCommand returns a text with no escape character, quote or placeholder sentinel
// as it is, without the scan. The answer must be the scan's own, field for field, for every shell.
import { describe, it, expect } from "vitest";
import {
  MAX_INPUT,
  normalizeCommand,
  scanCommand,
  type ShellKind,
} from "../../src/analysis/commandNormalize.js";

const SHELLS: ShellKind[] = ["cmd", "powershell", "unknown"];
const PLAIN =
  "abcCERTUTILpowershell -/\\:.=+0123456789 \t\n\r(){}[]|&<>;,%$@!~?\u00e9\u4e2d\ud83d\ude00\ud800";
const SPECIAL = "^`'\"\uE000\uE001";

// A small deterministic generator, so a failure reproduces.
function* strings(count: number, alphabet: string, seed: number): Generator<string> {
  let x = seed;
  const next = () => (x = (x * 1103515245 + 12345) % 2147483648);
  for (let n = 0; n < count; n++) {
    const len = next() % 80;
    let s = "";
    for (let i = 0; i < len; i++) s += alphabet[next() % alphabet.length];
    yield s;
  }
}

describe("normalizeCommand's fast path (#3676)", () => {
  it("answers exactly as the scan for texts without any character the scan acts on", () => {
    for (const s of strings(3000, PLAIN, 7)) {
      for (const shell of SHELLS) expect(normalizeCommand(s, shell)).toEqual(scanCommand(s, shell));
    }
  });

  it("still scans a text that has one", () => {
    for (const s of strings(3000, PLAIN + SPECIAL, 11)) {
      for (const shell of SHELLS) expect(normalizeCommand(s, shell)).toEqual(scanCommand(s, shell));
    }
  });

  it("keeps the placeholder case and the length guard", () => {
    // PH_RE rewrites a placeholder-shaped run even with no quote in the text.
    const placeholder = "run \uE0000\uE001 now";
    expect(normalizeCommand(placeholder)).toEqual(scanCommand(placeholder, "unknown"));
    expect(normalizeCommand(placeholder).changed).toBe(true);
    const atLimit = "a".repeat(MAX_INPUT);
    expect(normalizeCommand(atLimit)).toEqual({
      text: atLimit,
      changed: false,
      tricks: [],
      truncated: false,
    });
    const over = "a".repeat(MAX_INPUT + 1);
    expect(normalizeCommand(over).truncated).toBe(true);
    expect(normalizeCommand(undefined as unknown as string)).toEqual(scanCommand("", "unknown"));
  });
});
