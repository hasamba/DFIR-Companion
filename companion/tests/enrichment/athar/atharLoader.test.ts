import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { bundledAtharDir, bundledCommit, loadAtharRules } from "../../../src/enrichment/athar/ruleLoader.js";
import { ruleWith } from "./helpers.js";

let dir: string;
const logs: string[] = [];
const log = { warn: (m: string) => logs.push(m), info: () => undefined };

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "athar-"));
  logs.length = 0;
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe("Athar rule loader (#3168)", () => {
  it("loads the bundled rules when no override is set", () => {
    const set = loadAtharRules({}, log);
    expect(set.origin).toBe("bundled");
    expect(set.rules.length).toBeGreaterThan(150);
    expect(set.commit).toMatch(/^[0-9a-f]{40}$/);
  });

  it("runs only the override folder's rule when it holds one valid rule (AC7)", () => {
    mkdirSync(join(dir, "c2"));
    writeFileSync(join(dir, "c2", "one.yml"), ruleWith("  sel:\n    http.title: 'x'\n  condition: sel"));
    const set = loadAtharRules({ DFIR_ATHAR_RULES_DIR: dir }, log);
    expect(set.origin).toBe("override");
    expect(set.rules.map((r) => r.path)).toEqual(["c2/one.yml"]);
    expect(set.rules[0].bundled).toBe(false);
    expect(set.rules[0].url).toBeUndefined();
  });

  it("falls back to the bundled rules and names the folder when the override is missing (AC7)", () => {
    const missing = join(dir, "nope");
    const set = loadAtharRules({ DFIR_ATHAR_RULES_DIR: missing }, log);
    expect(set.origin).toBe("bundled");
    expect(logs.join("\n")).toContain(missing);
  });

  it("falls back when the override holds no valid rule", () => {
    writeFileSync(join(dir, "bad.yml"), "title: [unclosed");
    const set = loadAtharRules({ DFIR_ATHAR_RULES_DIR: dir }, log);
    expect(set.origin).toBe("bundled");
    expect(logs.join("\n")).toMatch(/holds no valid rule/);
  });

  it("skips and logs a malformed rule by file name while the others still run (AC8)", () => {
    writeFileSync(join(dir, "good.yml"), ruleWith("  sel:\n    http.title: 'x'\n  condition: sel"));
    writeFileSync(join(dir, "broken.yml"), "title: x\n  bad: : indentation\n");
    const set = loadAtharRules({ DFIR_ATHAR_RULES_DIR: dir }, log);
    expect(set.rules.map((r) => r.path)).toEqual(["good.yml"]);
    expect(set.skipped.map((s) => s.path)).toEqual(["broken.yml"]);
    expect(logs.some((l) => l.includes("broken.yml"))).toBe(true);
  });
});

describe("the bundled Athar folder (#3168, AC12)", () => {
  it("ships the DRL text and a SOURCE file with the pinned commit", () => {
    const root = bundledAtharDir()!;
    expect(existsSync(join(root, "LICENSE.Detection.Rules.md"))).toBe(true);
    expect(readFileSync(join(root, "LICENSE.Detection.Rules.md"), "utf8")).toMatch(
      /Detection Rule License \(DRL\) 1\.1/,
    );
    expect(bundledCommit(root)).toBe("54b3bb1f15723d81f8bad065019f6bd8e6f3331a");
  });
});

describe("Athar rule ids (#3168)", () => {
  it("keeps the first of two files with the same rule id and logs the copy", () => {
    const body = ruleWith("  sel:\n    http.title: 'x'\n  condition: sel");
    writeFileSync(join(dir, "a.yml"), body);
    writeFileSync(join(dir, "b.yml"), body);
    const set = loadAtharRules({ DFIR_ATHAR_RULES_DIR: dir }, log);
    expect(set.rules.map((r) => r.path)).toEqual(["a.yml"]);
    expect(set.skipped).toEqual([{ path: "b.yml", reason: "same rule id as a.yml" }]);
  });
});
