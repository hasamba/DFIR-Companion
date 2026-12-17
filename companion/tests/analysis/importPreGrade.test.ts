import { describe, it, expect, afterEach, vi } from "vitest";
import { aggregateEvents } from "../../src/analysis/eventAggregate.js";
import { applySeverityFloor } from "../../src/analysis/severityFloor.js";
import { createPreGrader } from "../../src/analysis/cloudStreamPreGrade.js";
import {
  currentImportPreGrader,
  runInImportPreGrade,
  runWithoutImportPreGrade,
} from "../../src/analysis/importPreGradeScope.js";
import { preGradedPipeline, withImportPreGrade } from "../../src/analysis/importPreGrade.js";
import { compileRuleset } from "../../src/analysis/taggerRules.js";
import { deltaSchema, stripAiExtractedFrom } from "../../src/analysis/responseSchema.js";
import { mergeDelta } from "../../src/analysis/stateMerge.js";
import { emptyState, type ForensicEvent, type Severity } from "../../src/analysis/stateTypes.js";
import type { MappedEvent } from "../../src/analysis/siemImport.js";
import { overCapNote } from "../../src/analysis/ingest/overCapNote.js";

// #3727: a whole-file import graded with the content tagger only AFTER its DFIR_MAX_EVENTS cut and its
// severity floor, so a row a rule grades High was cut as Low before any rule saw it. The import scope
// gives the shared aggregator the tagger's severity rules, at parity with the settle tagger.

const RULES = compileRuleset({
  office_child_ps: {
    any: [{ field: "commandLine", contains: "powershell.exe -nop" }],
    severity: "High",
    mitre: ["T1059.001"],
    tags: ["office-child"],
  },
});
const grader = createPreGrader(RULES);

function row(i: number, severity: Severity, extra: Partial<MappedEvent> = {}): MappedEvent {
  return {
    timestamp: `2026-01-01T00:00:${String(i).padStart(2, "0")}Z`,
    description: `process ${i} started`,
    severity,
    mitre: [],
    aggKey: `k${i}`,
    commandLine: `svc${i}.exe -run`,
    ...extra,
  };
}
const hit = (i: number, extra: Partial<MappedEvent> = {}): MappedEvent =>
  row(i, "Low", { commandLine: "powershell.exe -nop -w hidden -c iex", ...extra });
// Earlier Low rows fill the cap (graded rows keep earliest-first), the rule's row comes last.
const capped = (): MappedEvent[] => [row(1, "Low"), row(2, "Low"), row(3, "Low"), hit(9)];
const scoped = <T>(fn: () => T): Promise<T> => runInImportPreGrade(grader, async () => fn());

describe("the aggregator grades with the tagger's rules before its cap and floor (#3727)", () => {
  it("without a scope the rule's row is cut at the cap (the defect)", () => {
    const out = aggregateEvents(capped(), { maxEvents: 3 });
    expect(out.events.some((e) => e.commandLine?.includes("powershell"))).toBe(false);
  });

  it("inside an import scope the row is raised first, so it survives the cap", async () => {
    const out = await scoped(() => aggregateEvents(capped(), { maxEvents: 3 }));
    const kept = out.events.find((e) => e.commandLine?.includes("powershell"));
    expect(kept?.severity).toBe("High");
    expect(kept?.mitreTechniques).toContain("T1059.001");
    expect(kept?.taggerRaisedFrom).toBe("Low");
    expect(out.groups).toBe(4);
  });

  it("survives the aggregator's own floor and the floor applied after the parse", async () => {
    const floored = await scoped(() => aggregateEvents(capped(), { minSeverity: "Medium" }));
    expect(floored.events.map((e) => e.severity)).toEqual(["High"]);
    const parsed = await scoped(() => aggregateEvents(capped()));
    expect(applySeverityFloor(parsed.events, "Medium").map((e) => e.severity)).toEqual(["High"]);
    expect(aggregateEvents(capped(), { minSeverity: "Medium" }).events).toEqual([]);
  });

  it("one rule hit does not turn an all-Info feed into a graded one the floor would empty", async () => {
    const feed = [row(1, "Info"), row(2, "Info"), hit(9, { severity: "Info" })];
    const parsed = await scoped(() => aggregateEvents(feed));
    const kept = applySeverityFloor(parsed.events, "Medium");
    expect(kept).toHaveLength(3);
    expect(kept.find((e) => e.commandLine?.includes("powershell"))?.severity).toBe("High");
  });

  it("a raised row keeps the neutralised-notes mark, as an unraised one does (spread copies it)", async () => {
    const marks = (e: object) => Object.getOwnPropertySymbols(e).length;
    const raised = await scoped(() => aggregateEvents([hit(9)]));
    const plain = aggregateEvents([row(1, "Low")]);
    expect(raised.events[0].severity).toBe("High");
    expect(marks(raised.events[0])).toBe(marks(plain.events[0]));
    expect(marks(raised.events[0])).toBeGreaterThan(0);
  });

  it("rows no rule matches pass through unchanged, as the same objects", () => {
    const plain = row(1, "Low");
    expect(grader.gradeOne(plain)).toBe(plain);
    const info = row(2, "Info");
    expect(grader.gradeOne(info)).toBe(info);
  });

  it("a scope ends with its import: an aggregator made outside one grades nothing", async () => {
    await scoped(() => undefined);
    expect(currentImportPreGrader()).toBeUndefined();
  });
});

describe("parity with the settle tagger's exemptions (#3727)", () => {
  it("holds a row the import attributed to the case's own collector (#1477)", () => {
    const collector = hit(1, { origin: "collector" });
    expect(grader.gradeOne(collector)).toBe(collector);
  });

  it("raises a lab-setup row no higher than the lab-setup cap (#1946)", () => {
    const lab = hit(1, { path: "C:\\Users\\a\\AppData\\Local\\Temp\\vmware-a\\VMwareDnD\\1a2b\\run.ps1" });
    expect(grader.gradeOne(lab).severity).toBe("Medium");
  });

  it("keeps a vendor grade and an already-Critical row", () => {
    const critical = hit(1, { severity: "Critical" });
    expect(grader.gradeOne(critical)).toBe(critical);
  });

  it("records the import grade it raised from, and keeps an earlier record", () => {
    expect(grader.gradeOne(hit(1)).taggerRaisedFrom).toBe("Low");
    expect(grader.gradeOne(hit(1, { severity: "Info" })).taggerRaisedFrom).toBe("Info");
  });

  it("the batch grader the cloud stream uses counts the same raises", () => {
    const { rows, raised } = grader.grade([row(1, "Low"), hit(2)]);
    expect(raised).toBe(1);
    expect(rows[1].severity).toBe("High");
  });
});

describe("the raised-from grade reaches the forensic timeline (#2182 with #3727)", () => {
  const base = {
    findings: [],
    iocs: [],
    mitreTechniques: [],
    threadsOpened: [],
    threadsClosed: [],
    timelineNote: "",
    summary: "",
  };
  const event = (severity: Severity, taggerRaisedFrom?: Severity) => ({
    id: "e1",
    timestamp: "2026-01-01T00:00:09.000Z",
    description: "powershell started",
    severity,
    mitreTechniques: [],
    relatedFindingIds: [],
    ...(taggerRaisedFrom ? { taggerRaisedFrom } : {}),
  });
  const ctx = { windowSequence: -1, timestamp: "2026-02-01T00:00:00.000Z", sourceScreenshots: ["a.json"] };
  const merge = (state: ReturnType<typeof emptyState>, e: ReturnType<typeof event>) =>
    mergeDelta(state, deltaSchema.parse({ ...base, forensicEvents: [e] }), ctx);

  it("a pre-graded row is stored with its raw grade, and a re-import keeps both", () => {
    const first = merge(emptyState("c1"), event("High", "Low"));
    expect(first.forensicTimeline[0]).toMatchObject({ severity: "High", taggerRaisedFrom: "Low" });
    const again = merge(first, event("High", "Low"));
    expect(again.forensicTimeline[0]).toMatchObject({ severity: "High", taggerRaisedFrom: "Low" });
    expect(again.forensicTimeline[0].revisions).toBeUndefined();
    // With the tagger off, a re-import restates the raw grade: the tagger's grade still holds.
    const raw = merge(again, event("Low"));
    expect(raw.forensicTimeline[0]).toMatchObject({ severity: "High", taggerRaisedFrom: "Low" });
  });

  it("a model may not claim it", () => {
    const delta = deltaSchema.parse({ ...base, forensicEvents: [event("High", "Info")] });
    const stripped = stripAiExtractedFrom(delta).forensicEvents![0] as ForensicEvent;
    expect(stripped.taggerRaisedFrom).toBeUndefined();
  });
});

describe("the import entry points open the scope (#3727)", () => {
  afterEach(() => {
    delete process.env.TAGGER_AUTO;
    delete process.env.TAGGER_SCOPE;
  });
  const store = () => ({
    snapshot: vi.fn(async () => ({
      text: "x",
      ruleset: { ...RULES, source: "user" as const },
      label: undefined,
    })),
  });

  it("reads the rules once, and nested imports reuse the outer scope", async () => {
    const s = store();
    const seen = await withImportPreGrade(s, () =>
      withImportPreGrade(s, async () => currentImportPreGrader()?.gradeOne(hit(1)).severity),
    );
    expect(seen).toBe("High");
    expect(s.snapshot).toHaveBeenCalledTimes(1);
  });

  it("a held import (a Watson paste, #2918) opts out, and a nested entry point cannot opt back in", async () => {
    const s = store();
    const seen = await runWithoutImportPreGrade(() =>
      withImportPreGrade(s, async () => currentImportPreGrader()),
    );
    expect(seen).toBeUndefined();
    expect(s.snapshot).not.toHaveBeenCalled();
  });

  it("no scope when the tagger is off, super-only, or has no store", async () => {
    process.env.TAGGER_AUTO = "false";
    expect(await withImportPreGrade(store(), async () => currentImportPreGrader())).toBeUndefined();
    process.env.TAGGER_AUTO = "true";
    process.env.TAGGER_SCOPE = "super";
    expect(await withImportPreGrade(store(), async () => currentImportPreGrader())).toBeUndefined();
    delete process.env.TAGGER_SCOPE;
    expect(await withImportPreGrade(undefined, async () => currentImportPreGrader())).toBeUndefined();
  });

  it("the pipeline wrapper scopes whole-file imports and leaves the streamed ones alone", async () => {
    const pipeline = {
      label: "p",
      importSiem: async () => !!currentImportPreGrader(),
      importPlasoFile: async () => !!currentImportPreGrader(),
      hasAiProvider() {
        return this.label === "p";
      },
    };
    const wrapped = preGradedPipeline(pipeline, store())!;
    expect(await wrapped.importSiem()).toBe(true);
    expect(await wrapped.importPlasoFile()).toBe(false);
    expect(wrapped.hasAiProvider()).toBe(true);
    expect(preGradedPipeline(pipeline, undefined)).toBe(pipeline);
  });
});

describe("the over-cap clause says where the cut rows are (#3727)", () => {
  it("names the setting and the raw file, and is empty when nothing was cut", () => {
    expect(overCapNote({ groups: 2002, kept: 2000 })).toBe(
      ", 2 group(s) over the cap (raise DFIR_MAX_EVENTS or search the raw file)",
    );
    expect(overCapNote({ groups: 5, kept: 5 })).toBe("");
  });
});
