// #3903: a tagger regex runs against adversary-controlled event text on every import. A pattern
// with two inner wildcards (`powershell.*-x.*-enc`) backtracks for seconds on one long command line;
// the guard interrupts it, the rule does not fire on that event, and after a few such events the
// rule is skipped for the rest of the pass.
import { describe, expect, it, vi } from "vitest";
import { compileRuleset, matchEvent, matchEventGuarded } from "../../src/analysis/taggerRules.js";
import { runTagger } from "../../src/analysis/tagger.js";
import {
  countUnboundedRepeats,
  GUARDED_REGEX_MAX_TIMEOUTS,
  GUARDED_SINGLE_REPEAT_BUDGET_MS,
  GUARDED_SINGLE_REPEAT_LENGTH,
  type GuardedRegex,
} from "../../src/analysis/guardedRegex.js";
import { createPreGrader, preGradeTimeoutNote } from "../../src/analysis/cloudStreamPreGrade.js";
import { regexTimeoutLines, regexTimeoutSummary, runAndApplyTagger } from "../../src/analysis/taggerRun.js";
import * as serverLogger from "../../src/logging/serverLogger.js";
import type { TagsStore } from "../../src/analysis/tags.js";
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

  it("after repeated timeouts skips only LONG events: a short matching event is still graded", () => {
    // Three slow long events strike the rule out; a later short event must still be tagged.
    const events = Array.from({ length: 8 }, (_, i) => ev(`long${i}`, LONG));
    events.push(ev("short", "powershell -x y -enc Z"));
    events.push(ev("long-after", LONG));
    const only = { rules: [rule("slow")] };
    const started = performance.now();
    const result = runTagger(events, only);
    const elapsed = performance.now() - started;
    const slow = result.perRule[0];
    expect(slow.eventIds).toEqual(["short"]);
    expect(result.perEvent.map((e) => e.eventId)).toEqual(["short"]);
    // Every long event the rule did not grade is counted — timed out or skipped.
    expect(slow.timedOut).toBe(9);
    // The stall bound holds: only GUARDED_REGEX_MAX_TIMEOUTS long events actually ran.
    expect(elapsed).toBeLessThan(BOUND_MS);
    expect(GUARDED_REGEX_MAX_TIMEOUTS).toBe(3);
  });

  it("bounds a pathological one-repeat rule over many long events", () => {
    // One unbounded repeat (`{0,4}` is bounded), so it takes the one-repeat path and its 150 ms
    // budget. Unlike `a.*b`, which a fast machine can finish inside that budget (#3963), this pattern
    // needs seconds per 16 KB value on any machine, so the guard's behaviour is the same everywhere.
    const quad = compileRuleset({
      quad: { any: [{ field: "description", regex: "a.*a{0,4}b" }], tags: ["q"] },
    });
    const guarded = (quad.rules[0].any[0] as unknown as { op: { re: GuardedRegex } }).op.re;
    expect(countUnboundedRepeats(guarded.regex.source)).toBe(1);
    expect(guarded.budgetMs).toBe(GUARDED_SINGLE_REPEAT_BUDGET_MS);
    // Count the long values the regex actually ran on: the work the guard is meant to bound.
    let longRuns = 0;
    const realTest = guarded.regex.test.bind(guarded.regex);
    guarded.regex.test = (value: string) => {
      if (value.length > GUARDED_SINGLE_REPEAT_LENGTH) longRuns++;
      return realTest(value);
    };
    const events = Array.from({ length: 20 }, (_, i) => ev(`a${i}`, "a".repeat(16_384)));
    const started = performance.now();
    const result = runTagger(events, quad);
    const elapsed = performance.now() - started;
    // Only GUARDED_REGEX_MAX_TIMEOUTS long values ran (each stopped at its budget); the rest were
    // skipped without running, and every event the rule did not grade is counted.
    expect(longRuns).toBe(GUARDED_REGEX_MAX_TIMEOUTS);
    expect(result.perRule[0].timedOut).toBe(20);
    expect(result.perRule[0].matched).toBe(0);
    // ~3 x 150 ms of work; the wall-clock bound only backs that up, with headroom for a loaded runner.
    expect(elapsed).toBeLessThan(BOUND_MS);
  });

  it("the cloud-stream pre-grader keeps grading short rows after a rule struck out", () => {
    const graded = compileRuleset({
      slowHigh: {
        any: [{ field: "description", regex: "powershell.*-x.*-enc" }],
        severity: "High",
      },
    });
    const grader = createPreGrader(graded);
    const row = (description: string) =>
      ({
        timestamp: "2026-06-01T00:00:00Z",
        description,
        severity: "Info",
        mitre: [],
        aggKey: description.slice(0, 20),
      }) as unknown as Parameters<typeof grader.gradeOne>[0];
    for (let i = 0; i < 4; i++) expect(grader.gradeOne(row(LONG)).severity).toBe("Info");
    expect(grader.gradeOne(row("powershell -x y -enc Z")).severity).toBe("High");
    // Every row it could not grade is counted and stated at the end of the import.
    expect(grader.regexTimeouts().get("slowHigh")).toBe(4);
    const warn = vi.spyOn(serverLogger, "warnLine").mockImplementation(() => {});
    try {
      expect(preGradeTimeoutNote(grader)).toBe(
        '; pre-grade rule "slowHigh" stopped on 4 long event(s) (regex too slow) — those events were not graded by it',
      );
      expect(warn).toHaveBeenCalledTimes(1);
    } finally {
      warn.mockRestore();
    }
  });

  it("states the timeouts in plain words for the log, the activity line and the preview", () => {
    const events = Array.from({ length: 4 }, (_, i) => ev(`long${i}`, LONG));
    const result = runTagger(events, { rules: [rule("slow")] });
    const lines = regexTimeoutLines(result);
    expect(lines).toEqual([
      'rule "slow" stopped on 4 long event(s) (regex too slow) — those events were not graded by it',
    ]);
    expect(regexTimeoutSummary(result)).toBe(`; ${lines[0]}`);
    expect(regexTimeoutSummary(runTagger([ev("s", "x")], { rules: [rule("slow")] }))).toBe("");
  });

  it("writes one server log line per rule per pass when a regex timed out", async () => {
    const warn = vi.spyOn(serverLogger, "warnLine").mockImplementation(() => {});
    try {
      const result = runTagger([ev("l1", LONG), ev("l2", LONG)], { rules: [rule("slow")] });
      await runAndApplyTagger({
        caseId: "CASE-SYN-1",
        result,
        ruleset: { rules: [rule("slow")] },
        forensicTimeline: [],
        tagsStore: { addMany: async () => [] } as unknown as TagsStore,
        mutateForensic: false,
      });
      const lines = warn.mock.calls.map((c) => String(c[0])).filter((l) => l.includes("regex too slow"));
      expect(lines).toHaveLength(1);
      expect(lines[0]).toContain('[tagger] CASE-SYN-1 rule "slow" stopped on 2 long event(s)');
    } finally {
      warn.mockRestore();
    }
  });

  it("reports no timedOut field for a rule that never timed out", () => {
    const result = runTagger([ev("s", "powershell -x y -enc Z")], { rules: [rule("slow")] });
    expect(result.perRule[0]).not.toHaveProperty("timedOut");
    expect(result.perRule[0].eventIds).toEqual(["s"]);
  });
});
