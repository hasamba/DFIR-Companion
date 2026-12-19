import vm from "node:vm";
import { describe, expect, it, vi } from "vitest";
import {
  compileHuntRegex,
  HUNT_REGEX_GUARDED_LENGTH,
  HuntRegexTimeoutError,
  testHuntRegex,
} from "../../src/analysis/huntRegexGuard.js";

// A long Windows path list with many `temp` and `sub` segments and no `evil`: the shape that
// makes a two-wildcard hunt regex backtrack for seconds on one field (#3880).
function pathList(minLength: number): string {
  const parts: string[] = [];
  let length = 0;
  for (let index = 0; length < minLength; index++) {
    const part = `C:\\Users\\analyst\\AppData\\Local\\Temp\\sub${index}\\file${index}.dll`;
    parts.push(part);
    length += part.length + 1;
  }
  return parts.join(";");
}

describe("compileHuntRegex (#3880)", () => {
  const patterns = [
    ".*evil",
    ".*?evil",
    ".*.*evil",
    String.raw`.*\\temp\\.*evil\.exe`,
    ".*a|b",
    ".*|x",
    "^.*x",
    "x.*",
    "x.*?",
    "x.*$",
    "x|.*",
    ".*",
    String.raw`\.*x`,
    String.raw`x\.*`,
    String.raw`x\\.*`,
    "(a).*\\1",
    ".*(?<=b)c",
    ".*^x",
    "[.*]x",
  ];
  const flagSets = ["", "i", "s", "m", "u", "is"];
  const subjects = [
    "",
    "x",
    "evil",
    "EVIL",
    "line1\nevil",
    "a\nb\nc",
    "bc",
    "x.",
    "..x",
    "x\\",
    "*x",
    "aa",
    String.raw`C:\Windows\TEMP\dir\evil.exe`,
    String.raw`C:\Windows\TEMP\dir\good.exe`,
    pathList(500),
  ];

  it("gives the same test() result as the analyst's original pattern", () => {
    for (const pattern of patterns) {
      for (const flags of flagSets) {
        const original = new RegExp(pattern, flags);
        const compiled = compileHuntRegex(pattern, flags);
        for (const subject of subjects) {
          expect(compiled.test(subject), `${pattern} /${flags} on ${JSON.stringify(subject)}`).toBe(
            original.test(subject),
          );
        }
      }
    }
  });

  it("drops a redundant leading .* but never an anchored or escaped one", () => {
    expect(compileHuntRegex(String.raw`.*\\temp\\.*evil\.exe`, "i").source).toBe(
      String.raw`\\temp\\.*evil\.exe`,
    );
    expect(compileHuntRegex(".*.*?evil", "").source).toBe("evil");
    expect(compileHuntRegex("evil.*", "").source).toBe("evil");
    expect(compileHuntRegex("^.*x", "").source).toBe("^.*x");
    expect(compileHuntRegex("x.*$", "").source).toBe("x.*$");
    expect(compileHuntRegex(String.raw`\.*x`, "").source).toBe(String.raw`\.*x`);
    expect(compileHuntRegex(String.raw`x\.*`, "").source).toBe(String.raw`x\.*`);
    expect(compileHuntRegex(String.raw`x\\.*`, "").source).toBe(String.raw`x\\`);
  });

  it("makes the reported query fast on a 16k-character path list", () => {
    const subject = pathList(16_700);
    const regex = compileHuntRegex(String.raw`.*\\temp\\.*evil\.exe`, "i");
    const started = performance.now();
    expect(regex.test(subject)).toBe(false);
    expect(regex.test(`${subject};C:\\Temp\\x\\evil.exe`)).toBe(true);
    expect(performance.now() - started).toBeLessThan(500);
  });
});

describe("testHuntRegex (#3880)", () => {
  it("interrupts a slow match on a long field at the remaining time budget", () => {
    // ~4 s unguarded on a typical host.
    const subject = pathList(30_000);
    expect(subject.length).toBeGreaterThan(HUNT_REGEX_GUARDED_LENGTH);
    const regex = compileHuntRegex("temp.*sub.*evil", "i");
    const started = performance.now();
    expect(() => testHuntRegex(regex, subject, 300)).toThrow(HuntRegexTimeoutError);
    expect(performance.now() - started).toBeLessThan(1_500);
  });

  it("returns the real result on a long field that matches quickly", () => {
    const subject = `${pathList(5_000)};C:\\Temp\\sub\\evil.exe`;
    expect(testHuntRegex(compileHuntRegex("evil\\.exe", "i"), subject, 1_000)).toBe(true);
    expect(testHuntRegex(compileHuntRegex("nothing-here", "i"), subject, 1_000)).toBe(false);
  });

  it("keeps short fields on the direct path, without the vm sandbox", () => {
    const spy = vi.spyOn(vm.Script.prototype, "runInContext");
    try {
      expect(testHuntRegex(/evil/i, "C:\\Temp\\EVIL.exe", 1_000)).toBe(true);
      expect(testHuntRegex(/evil/i, "a".repeat(HUNT_REGEX_GUARDED_LENGTH), 1_000)).toBe(false);
      expect(spy).not.toHaveBeenCalled();
      expect(testHuntRegex(/evil/i, "a".repeat(HUNT_REGEX_GUARDED_LENGTH + 1), 1_000)).toBe(false);
      expect(spy).toHaveBeenCalledTimes(1);
    } finally {
      spy.mockRestore();
    }
  });
});
