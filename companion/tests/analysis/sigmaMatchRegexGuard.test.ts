// #3903: Sigma `|re` values and glob wildcards compile to regexes that run against long,
// adversary-controlled command lines in the dry-run and the import pass. A slow one is interrupted
// and answers "incomplete" — never a match, never a non-match — so the dry-run counts the row as
// undecided and the import pass never grades on it.
import { describe, expect, it, vi } from "vitest";
import { parseSigmaRule } from "../../src/analysis/sigmaRule.js";
import { compileSigmaRule, lookupPath, type SigmaTri } from "../../src/analysis/sigmaMatch.js";
import { compileSigmaExclusions, isSigmaExcluded } from "../../src/analysis/sigmaExclusions.js";
import { dryRunSigmaText } from "../../src/analysis/sigmaDryRun.js";
import { buildSigmaRuleSet } from "../../src/analysis/sigmaRuleSet.js";
import {
  createSigmaImportGrader,
  sigmaImportNote,
  sigmaMatchesFor,
} from "../../src/analysis/sigmaImportGrade.js";
import * as serverLogger from "../../src/logging/serverLogger.js";
import type { HuntEventSource, HuntSourceRequest } from "../../src/analysis/huntQueryExecutor.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { CANONICAL_EVENT_SCHEMA_VERSION, upgradeForensicEvent } from "../../src/analysis/canonicalEvent.js";

type Row = Record<string, unknown>;
const BOUND_MS = 2_000;
// ~16 KB of `c:\temp\x ` segments and no `evil.exe`: ~14 s unguarded for two inner wildcards.
const LONG = "c:\\temp\\x ".repeat(1_600);

function compile(detection: string, condition = "sel") {
  const r = parseSigmaRule(
    `title: T\nlogsource:\n  product: test\ndetection:\n${detection}\n  condition: ${condition}\n`,
  );
  if (!r.ok) throw new Error(r.refusals.map((x) => `${x.path}: ${x.message}`).join("\n"));
  return compileSigmaRule(r.rule);
}
const run = (c: ReturnType<typeof compile>, rec: Row): SigmaTri =>
  c.evaluate(rec, (r, f) => lookupPath(r, f));

// Three wildcards; after the leading one is stripped, `temp.*x.*evil\.exe` still has two.
// (A Sigma `\*` is a literal star, so the value avoids backslashes before wildcards.)
const SLOW_CONTAINS = "  sel:\n    CommandLine|contains: '*temp*x*evil.exe'";

describe("Sigma regex guard (#3903)", () => {
  it("answers incomplete, fast, for a two-wildcard contains value on a long command line", () => {
    const c = compile(SLOW_CONTAINS);
    const started = performance.now();
    expect(run(c, { CommandLine: LONG })).toBe("incomplete");
    expect(performance.now() - started).toBeLessThan(BOUND_MS);
    expect(run(c, { CommandLine: "c:\\temp\\a\\x\\evil.exe" })).toBe(true);
    expect(run(c, { CommandLine: "c:\\temp\\a" })).toBe(false);
  });

  it("keeps the timeout out of a negated selection: not(incomplete) is still undecided", () => {
    const c = compile(`${SLOW_CONTAINS}\n  other:\n    CommandLine|contains: temp`, "other and not sel");
    expect(run(c, { CommandLine: LONG })).toBe("incomplete");
  });

  it("does not let a slow value hide a definite hit from a sibling value", () => {
    const c = compile("  sel:\n    CommandLine|contains:\n      - '*temp*x*evil.exe'\n      - 'temp\\x'");
    expect(run(c, { CommandLine: LONG })).toBe(true);
  });

  it("answers a leading-.* |re value definitely on a long value it can scan cheaply", () => {
    const c = compile("  sel:\n    CommandLine|re: '(?i).*\\\\temp\\\\.*evil\\.exe'");
    // Few `\temp\` starts: the stripped single-wildcard pattern finishes well inside its budget.
    const cheap = "c:\\windows\\system32\\cmd.exe /c dir ".repeat(500);
    const started = performance.now();
    expect(run(c, { CommandLine: cheap })).toBe(false);
    expect(run(c, { CommandLine: `${cheap}c:\\TEMP\\evil.exe` })).toBe(true);
    expect(performance.now() - started).toBeLessThan(BOUND_MS);
  });

  it("answers incomplete for a slow |re value and a slow keyword", () => {
    const re = compile("  sel:\n    CommandLine|re: 'temp.*x.*evil'");
    expect(run(re, { CommandLine: LONG })).toBe("incomplete");
    const kw = compile("  keywords:\n    - '*temp*x*evil.exe'", "keywords");
    expect(run(kw, { CommandLine: LONG })).toBe("incomplete");
  });

  it("stops running a rule's slow regex on long values after repeated timeouts", () => {
    const c = compile(SLOW_CONTAINS);
    for (let i = 0; i < 3; i++) expect(run(c, { CommandLine: LONG })).toBe("incomplete");
    const started = performance.now();
    for (let i = 0; i < 20; i++) expect(run(c, { CommandLine: LONG })).toBe("incomplete");
    expect(performance.now() - started).toBeLessThan(200);
    // Short values still answer definitely.
    expect(run(c, { CommandLine: "c:\\temp\\a\\x\\evil.exe" })).toBe(true);
  });

  it("treats a timed-out exclusion as not excluded instead of throwing", () => {
    const ex = compileSigmaExclusions(new Map([["r1", [{ field: "CommandLine", value: "*temp*x*evil*" }]]]));
    const started = performance.now();
    expect(isSigmaExcluded({ CommandLine: LONG }, (r, f) => lookupPath(r, f), ex.get("r1"))).toBe(false);
    expect(performance.now() - started).toBeLessThan(BOUND_MS);
    expect(isSigmaExcluded({ CommandLine: "a temp x evil" }, (r, f) => lookupPath(r, f), ex.get("r1"))).toBe(
      true,
    );
  });

  it("counts a timed-out row as undecided in the dry-run, not matched", async () => {
    const event = (id: string, cmd: string) =>
      upgradeForensicEvent({
        id,
        timestamp: "2026-01-01T00:00:00Z",
        description: "d",
        severity: "Info",
        sources: [],
        canonical: {
          schemaVersion: CANONICAL_EVENT_SCHEMA_VERSION,
          event: { category: "process", type: "observation" },
          process: { name: "cmd.exe", executable: "C:\\Windows\\System32\\cmd.exe", commandLine: cmd },
        },
      } as unknown as ForensicEvent);
    const rows = [event("slow", LONG), event("hit", "c:\\temp\\a\\x\\evil.exe"), event("miss", "dir")];
    const source: HuntEventSource = {
      async readPage(r: HuntSourceRequest) {
        return { events: r.dataset === "forensic" ? rows : [], nextCursor: null };
      },
    };
    const text = [
      "title: T",
      "logsource:",
      "  category: process_creation",
      "  product: windows",
      "detection:",
      "  sel:",
      "    CommandLine|contains: '*temp*x*evil.exe'",
      "  condition: sel",
    ].join("\n");
    const started = performance.now();
    const out = await dryRunSigmaText(text, source, { caseId: "c1", datasets: ["forensic"] });
    expect(performance.now() - started).toBeLessThan(BOUND_MS);
    if (!out.ok) throw new Error(JSON.stringify(out.refusals));
    expect(out.matched).toBe(1);
    expect(out.undecided).toBe(1);
    expect(out.sampleIds).toEqual(["hit"]);
  });
});

// #3903 follow-up: on the import pass a slow Sigma regex must never switch a rule off for short
// rows, and every row it could not decide must be counted where the analyst reads the import.
describe("Sigma regex guard on the import pass (#3903 follow-up)", () => {
  const ruleFile = {
    path: "rules/cloud/aws/cloudtrail/slow.yml",
    text: [
      "title: Slow agent rule",
      "id: 00000000-0000-4000-8000-00000000s10w",
      "status: test",
      "author: Example Author",
      "logsource:",
      "  product: aws",
      "  service: cloudtrail",
      "detection:",
      "  sel:",
      "    userAgent|contains: '*temp*x*evil.exe'",
      "  condition: sel",
      "level: high",
      "",
    ].join("\n"),
  };
  const set = () => buildSigmaRuleSet([ruleFile], { release: "r-test", commit: "abc123" });

  it("after three slow long rows a short matching row is still graded", () => {
    const snapshot = createSigmaImportGrader(set()).snapshot()!;
    for (let i = 0; i < 4; i++)
      expect(sigmaMatchesFor(snapshot, "aws-cloudtrail", { userAgent: LONG })).toEqual([]);
    const hit = sigmaMatchesFor(snapshot, "aws-cloudtrail", { userAgent: "c:\\temp\\a\\x\\evil.exe" });
    expect(hit.map((r) => r.title)).toEqual(["Slow agent rule"]);
  });

  it("counts the undecided rows per rule and states them in the import note and the server log", () => {
    const warn = vi.spyOn(serverLogger, "warnLine").mockImplementation(() => {});
    try {
      const snapshot = createSigmaImportGrader(set()).snapshot()!;
      for (let i = 0; i < 5; i++) sigmaMatchesFor(snapshot, "aws-cloudtrail", { userAgent: LONG });
      sigmaMatchesFor(snapshot, "aws-cloudtrail", { userAgent: "short and harmless" });
      const note = sigmaImportNote(snapshot, 0);
      expect(note).toContain(
        'Sigma rule "Slow agent rule" [00000000-0000-4000-8000-00000000s10w] stopped on 5 long value(s) (regex too slow) — those rows were not graded by it',
      );
      const lines = warn.mock.calls.map((c) => String(c[0])).filter((l) => l.includes("regex too slow"));
      expect(lines).toHaveLength(1);
      // A fresh import starts its own count.
      expect(sigmaImportNote(createSigmaImportGrader(set()).snapshot(), 0)).not.toContain("regex too slow");
    } finally {
      warn.mockRestore();
    }
  });
});
