import { describe, it, expect } from "vitest";
import { emptyState, type InvestigationState } from "../../src/analysis/stateTypes.js";
import {
  AnalystEditConflict,
  acceptAiText,
  editAnalystText,
  keepAnalystText,
  keepConcurrentAnalystText,
  mergeAnalystText,
  withGeneratedNarrative,
} from "../../src/analysis/analystEdits.js";

const AT = "2026-12-01T10:00:00.000Z";

function base(over: Partial<InvestigationState> = {}): InvestigationState {
  return { ...emptyState("C1"), attackerPath: "AI path", narrativeTimeline: "AI story", ...over };
}

describe("editAnalystText", () => {
  it("puts the analyst text in the field and marks who and when", () => {
    const s = editAnalystText(base(), "attackerPath", "Analyst path", "alice", AT);
    expect(s.attackerPath).toBe("Analyst path");
    expect(s.analystEdits?.attackerPath).toEqual({ editedAt: AT, editedBy: "alice" });
    expect(s.narrativeTimeline).toBe("AI story");
  });

  it("does not mutate the input state", () => {
    const before = base();
    editAnalystText(before, "narrativeTimeline", "x", "alice", AT);
    expect(before.narrativeTimeline).toBe("AI story");
    expect(before.analystEdits).toBeUndefined();
  });

  it("keeps a pending AI version on a new save (#3848)", () => {
    const s = base({ analystEdits: { attackerPath: { editedAt: AT, editedBy: "a", aiVersion: "new AI" } } });
    const later = "2026-12-01T11:00:00.000Z";
    expect(editAnalystText(s, "attackerPath", "mine 2", "bob", later).analystEdits?.attackerPath).toEqual({
      editedAt: later,
      editedBy: "bob",
      aiVersion: "new AI",
    });
  });

  it("clears the AI version when the saved text is that AI text", () => {
    const s = base({ analystEdits: { attackerPath: { editedAt: AT, editedBy: "a", aiVersion: "new AI" } } });
    expect(editAnalystText(s, "attackerPath", " new AI ", "bob", AT).analystEdits?.attackerPath).toEqual({
      editedAt: AT,
      editedBy: "bob",
    });
  });

  it("edit, AI run, edit again: the AI version still waits (#3848)", () => {
    const first = editAnalystText(base(), "narrativeTimeline", "mine v1", "alice", AT);
    const merged = { ...first, ...mergeAnalystText(first, { narrativeTimeline: "AI v2" }) };
    expect(merged.analystEdits?.narrativeTimeline?.aiVersion).toBe("AI v2");
    const second = editAnalystText(merged, "narrativeTimeline", "mine v2", "alice", AT, "mine v1");
    expect(second.narrativeTimeline).toBe("mine v2");
    expect(second.analystEdits?.narrativeTimeline?.aiVersion).toBe("AI v2");
  });

  it("refuses a save made from text that has since changed", () => {
    expect(() => editAnalystText(base(), "attackerPath", "x", "a", AT, "older AI path")).toThrow(
      AnalystEditConflict,
    );
    expect(editAnalystText(base(), "attackerPath", "x", "a", AT, "AI path").attackerPath).toBe("x");
  });

  it("keeps an explicit empty text as the analyst's choice", () => {
    const s = editAnalystText(base(), "narrativeTimeline", "", "a", AT);
    expect(s.narrativeTimeline).toBe("");
    expect(s.analystEdits?.narrativeTimeline?.editedBy).toBe("a");
  });
});

describe("mergeAnalystText (what a synthesis delta does)", () => {
  it("takes the AI text when the section was never edited", () => {
    expect(mergeAnalystText(base(), { attackerPath: "new AI", narrativeTimeline: "" })).toEqual({
      attackerPath: "new AI",
      narrativeTimeline: "AI story",
    });
  });

  it("keeps the analyst text and stores a different AI text alongside", () => {
    const s = editAnalystText(base(), "attackerPath", "mine", "alice", AT);
    const out = mergeAnalystText(s, { attackerPath: "new AI", narrativeTimeline: "new story" });
    expect(out.attackerPath).toBe("mine");
    expect(out.narrativeTimeline).toBe("new story");
    expect(out.analystEdits?.attackerPath).toEqual({ editedAt: AT, editedBy: "alice", aiVersion: "new AI" });
  });

  it("clears the pending version when the AI now writes the analyst's text", () => {
    const s = base({
      attackerPath: "mine",
      analystEdits: { attackerPath: { editedAt: AT, editedBy: "a", aiVersion: "old AI" } },
    });
    expect(mergeAnalystText(s, { attackerPath: " mine " }).analystEdits?.attackerPath).toEqual({
      editedAt: AT,
      editedBy: "a",
    });
  });

  it("leaves the mark and pending version alone when the delta has no text", () => {
    const mark = { editedAt: AT, editedBy: "a", aiVersion: "old AI" };
    const s = base({ attackerPath: "mine", analystEdits: { attackerPath: mark } });
    const out = mergeAnalystText(s, {});
    expect(out.attackerPath).toBe("mine");
    expect(out.analystEdits?.attackerPath).toEqual(mark);
  });
});

describe("acceptAiText / keepAnalystText", () => {
  const edited = base({
    attackerPath: "mine",
    analystEdits: { attackerPath: { editedAt: AT, editedBy: "a", aiVersion: "new AI" } },
  });

  it("accepting replaces the analyst text and clears the mark", () => {
    const s = acceptAiText(edited, "attackerPath", "new AI");
    expect(s.attackerPath).toBe("new AI");
    expect(s.analystEdits?.attackerPath).toBeUndefined();
  });

  it("refuses to accept a version the analyst was not shown", () => {
    expect(() => acceptAiText(edited, "attackerPath", "something else")).toThrow(AnalystEditConflict);
    expect(() => acceptAiText(base(), "attackerPath", "x")).toThrow(AnalystEditConflict);
  });

  it("keep mine discards the AI version and keeps the mark", () => {
    const s = keepAnalystText(edited, "attackerPath", "new AI");
    expect(s.attackerPath).toBe("mine");
    expect(s.analystEdits?.attackerPath).toEqual({ editedAt: AT, editedBy: "a" });
    expect(() => keepAnalystText(edited, "attackerPath", "other")).toThrow(AnalystEditConflict);
  });
});

describe("withGeneratedNarrative (the Generate button)", () => {
  it("writes the narrative when the analyst never edited it", () => {
    const r = withGeneratedNarrative(base(), "fresh");
    expect(r.state.narrativeTimeline).toBe("fresh");
    expect(r.aiVersionPending).toBe(false);
  });

  it("keeps an edited narrative and stores the generated one aside", () => {
    const s = editAnalystText(base(), "narrativeTimeline", "mine", "a", AT);
    const r = withGeneratedNarrative(s, "fresh");
    expect(r.state.narrativeTimeline).toBe("mine");
    expect(r.state.analystEdits?.narrativeTimeline?.aiVersion).toBe("fresh");
    expect(r.aiVersionPending).toBe(true);
  });

  it("an empty generation never touches an edited narrative", () => {
    const s = editAnalystText(base(), "narrativeTimeline", "mine", "a", AT);
    const r = withGeneratedNarrative(s, "  ");
    expect(r.state).toEqual(s);
    expect(r.aiVersionPending).toBe(false);
  });
});

describe("keepConcurrentAnalystText (synthesis persist guard)", () => {
  it("the store's edit wins when it landed while the model was thinking", () => {
    const seen = base();
    const latest = editAnalystText(seen, "attackerPath", "mine", "a", AT);
    const run = { ...seen, attackerPath: "new AI" };
    const out = keepConcurrentAnalystText(run, latest, seen);
    expect(out.attackerPath).toBe("mine");
    expect(out.analystEdits?.attackerPath?.editedBy).toBe("a");
  });

  it("a keep-mine or accept during the run wins too", () => {
    const seen = base({
      attackerPath: "mine",
      analystEdits: { attackerPath: { editedAt: AT, editedBy: "a", aiVersion: "v1" } },
    });
    const latest = acceptAiText(seen, "attackerPath", "v1");
    const run = mergeAnalystText(seen, { attackerPath: "v2" });
    const out = keepConcurrentAnalystText({ ...seen, ...run }, latest, seen);
    expect(out.attackerPath).toBe("v1");
    expect(out.analystEdits?.attackerPath).toBeUndefined();
  });

  it("an unchanged mark keeps the run's own (already protected) result", () => {
    const seen = editAnalystText(base(), "attackerPath", "mine", "a", AT);
    const run = { ...seen, ...mergeAnalystText(seen, { attackerPath: "v2" }) };
    expect(keepConcurrentAnalystText(run, seen, seen)).toEqual(run);
  });
});

describe("mergeDelta keeps analyst edits (#3215)", async () => {
  const { mergeDelta } = await import("../../src/analysis/stateMerge.js");
  const ctx = { windowSequence: 1, timestamp: "2026-12-02T10:00:00.000Z", sourceScreenshots: [] };
  const delta = {
    findings: [],
    iocs: [],
    mitreTechniques: [],
    threadsOpened: [],
    threadsClosed: [],
    timelineNote: "",
    summary: "",
  };

  it("a synthesis delta keeps the edited Attack Path and narrative, the marks survive the merge", () => {
    const s = editAnalystText(base(), "attackerPath", "mine", "alice", AT);
    const out = mergeDelta(s, { ...delta, attackerPath: "AI v2", narrativeTimeline: "story v2" }, ctx);
    expect(out.attackerPath).toBe("mine");
    expect(out.analystEdits?.attackerPath?.aiVersion).toBe("AI v2");
    expect(out.narrativeTimeline).toBe("story v2");
  });

  it("a delta with no text (an import window) leaves the marks as they were", () => {
    const s = editAnalystText(base(), "narrativeTimeline", "mine", "alice", AT);
    expect(mergeDelta(s, delta, ctx).analystEdits).toEqual(s.analystEdits);
  });
});
