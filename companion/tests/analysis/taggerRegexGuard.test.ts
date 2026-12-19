// #3903: a tagger regex runs against adversary-controlled event text on every import. A pattern
// with two inner wildcards (`powershell.*-x.*-enc`) backtracks for seconds on one long command line;
// the guard interrupts it, the rule does not fire on that event, and after a few such events the
// rule is skipped for the rest of the pass.
import { describe, expect, it } from "vitest";
import { compileRuleset, matchEvent, matchEventGuarded } from "../../src/analysis/taggerRules.js";
import { runTagger } from "../../src/analysis/tagger.js";
import { GUARDED_REGEX_MAX_TIMEOUTS } from "../../src/analysis/guardedRegex.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

function ev(id: string, description: string): ForensicEvent {
  return {
    id,
    timestamp: "2026-06-01T00:00:00Z",
    description,
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

// ~14 KB: under FIELD_SCAN_CAP, ~6 s unguarded for the two-wildcard rule.
const LONG = "powershell -x ".repeat(1_000);
const BOUND_MS = 2_000;

const ruleset = compileRuleset({
  slow: {
    any: [{ field: "description", regex: "powershell.*-x.*-enc" }],
    tags: ["slow"],
  },
  stripped: {
    any: [{ field: "description", regex: ".*powershell.*-enc.*" }],
    tags: ["stripped"],
  },
  guardInNone: {
    all: [{ field: "description", contains: "powershell" }],
    none: [{ field: "description", regex: "powershell.*-x.*-enc" }],
    tags: ["benign-powershell"],
  },
});
const rule = (id: string) => ruleset.rules.find((r) => r.id === id)!;

describe("tagger regex guard (#3903)", () => {
  it("interrupts a two-wildcard rule on a long description and reports a timeout", () => {
    const started = performance.now();
    expect(matchEventGuarded(ev("e1", LONG), rule("slow"))).toBe("timeout");
    expect(matchEvent(ev("e1", LONG), rule("slow"))).toBe(false);
    expect(performance.now() - started).toBeLessThan(BOUND_MS);
  });

  it("still matches the same rule on a short matching description", () => {
    expect(matchEvent(ev("e2", "powershell -x bypass -enc SQBFAFgA"), rule("slow"))).toBe(true);
    expect(matchEventGuarded(ev("e2", "powershell -x bypass -enc SQBFAFgA"), rule("slow"))).toBe(true);
  });

  it("answers a leading/trailing .* rule definitely on long text it can scan cheaply", () => {
    // One `powershell` start in ~14 KB: the stripped `powershell.*-enc` finishes inside its budget.
    const cheap = `powershell -nop ${"cmd /c dir c:\\ ".repeat(800)}`;
    const started = performance.now();
    expect(matchEventGuarded(ev("e3", cheap), rule("stripped"))).toBe(false);
    expect(matchEventGuarded(ev("e3", `${cheap} -enc AAA`), rule("stripped"))).toBe(true);
    expect(performance.now() - started).toBeLessThan(BOUND_MS);
  });

  it("never reports a match for a stripped single-wildcard rule on dense long text, and stays bounded", () => {
    // Many `powershell` starts and no `-enc`: near the budget either way, so only the bound and the
    // absence of a false match are pinned — a definite false or a timeout are both correct.
    const started = performance.now();
    expect(matchEventGuarded(ev("e6", LONG), rule("stripped"))).not.toBe(true);
    expect(performance.now() - started).toBeLessThan(BOUND_MS);
  });

  it("never turns a timed-out condition inside none: into a match", () => {
    expect(matchEvent(ev("e4", LONG), rule("guardInNone"))).toBe(false);
    expect(matchEvent(ev("e5", "powershell -nop"), rule("guardInNone"))).toBe(true);
  });

  it("skips a rule after repeated timeouts in one pass and counts them", () => {
    const events = Array.from({ length: 8 }, (_, i) => ev(`long${i}`, LONG));
    events.push(ev("short", "powershell -x y -enc Z"));
    const only = { rules: [rule("slow")] };
    const started = performance.now();
    const result = runTagger(events, only);
    const elapsed = performance.now() - started;
    const slow = result.perRule[0];
    expect(slow.timedOut).toBe(GUARDED_REGEX_MAX_TIMEOUTS);
    // Skipped for the rest of the pass: the short row after the long ones is not evaluated.
    expect(slow.eventIds).toEqual([]);
    expect(elapsed).toBeLessThan(BOUND_MS);
  });

  it("reports no timedOut field for a rule that never timed out", () => {
    const result = runTagger([ev("s", "powershell -x y -enc Z")], { rules: [rule("slow")] });
    expect(result.perRule[0]).not.toHaveProperty("timedOut");
    expect(result.perRule[0].eventIds).toEqual(["s"]);
  });
});
