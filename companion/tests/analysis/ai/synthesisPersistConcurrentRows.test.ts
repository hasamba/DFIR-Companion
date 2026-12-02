// #3205: a row another writer demoted (deleted) or re-graded (rewrote) while synthesis waited on the
// model must not come back from synthesis's pre-call copy when synthesis saves. The merge is three-way:
// loaded (snapshot) vs latest (store now) decides who changed a row; synthesis keeps its own copy only
// of rows nobody else touched.
import { describe, it, expect } from "vitest";
import { mergeConcurrentAdditions } from "../../../src/analysis/ai/synthesisPersist.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../../src/analysis/stateTypes.js";

function ev(over: Partial<ForensicEvent> & { id: string }): ForensicEvent {
  return {
    timestamp: "2026-05-26T08:35:23Z",
    description: "event on WS-A",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...over,
  };
}

function st(forensicTimeline: ForensicEvent[], extra: Partial<InvestigationState> = {}): InvestigationState {
  return { ...emptyState("C1"), forensicTimeline, ...extra };
}

const ids = (s: InvestigationState): string[] => s.forensicTimeline.map((e) => e.id);
const byId = (s: InvestigationState, id: string) => s.forensicTimeline.find((e) => e.id === id);

describe("mergeConcurrentAdditions — rows changed by another writer during the model call (#3205)", () => {
  const k1 = ev({ id: "k1", timestamp: "2026-05-26T08:00:00Z" });
  const i1 = ev({ id: "i1", timestamp: "2026-05-26T09:00:00Z", severity: "Info" });

  it("a row demoted (removed) while synthesis ran stays removed", () => {
    const loaded = st([k1, i1]);
    const next = st([k1, { ...i1, relatedFindingIds: ["f1"] }]);
    const latest = st([k1]);
    expect(ids(mergeConcurrentAdditions(loaded, next, latest))).toEqual(["k1"]);
  });

  it("a row re-graded while synthesis ran takes the store's copy, keeping this run's finding links", () => {
    const loaded = st([k1]);
    const next = st([{ ...k1, relatedFindingIds: ["f1"] }]);
    const latest = st([{ ...k1, severity: "Medium", description: "regraded by Sigma" }]);
    const row = byId(mergeConcurrentAdditions(loaded, next, latest), "k1");
    expect(row?.severity).toBe("Medium");
    expect(row?.description).toBe("regraded by Sigma");
    expect(row?.relatedFindingIds).toEqual(["f1"]);
  });

  it("a row nobody else touched keeps synthesis's own copy (build-time cap, merged sources)", () => {
    const loaded = st([k1]);
    const mine = {
      ...k1,
      severity: "Medium" as const,
      sources: ["a.csv", "b.csv"],
      relatedFindingIds: ["f1"],
    };
    const next = st([mine]);
    // The store's copy is the snapshot's, with keys in a different order — still "untouched".
    const reordered = Object.fromEntries(Object.entries(k1).reverse()) as unknown as ForensicEvent;
    const latest = st([reordered]);
    expect(byId(mergeConcurrentAdditions(loaded, next, latest), "k1")).toEqual(mine);
  });

  it("a row added while synthesis ran is still carried forward", () => {
    const added = ev({ id: "n1", timestamp: "2026-05-26T10:00:00Z" });
    const loaded = st([k1]);
    const next = st([k1]);
    const latest = st([k1, added]);
    expect(ids(mergeConcurrentAdditions(loaded, next, latest))).toEqual(["k1", "n1"]);
  });

  it("a correlation survivor another writer changed: the absorbed row comes back, its fold is undone", () => {
    const s = ev({ id: "s", timestamp: "2026-05-26T08:00:00Z" });
    const a = ev({ id: "a", timestamp: "2026-05-26T08:00:01Z" });
    const loaded = st([s, a]);
    const next = st([{ ...s, sources: ["x", "y"] }], { eventAliases: { a: "s" } });
    const latest = st([{ ...s, severity: "Medium" }, a]);
    const merged = mergeConcurrentAdditions(loaded, next, latest);
    expect(ids(merged)).toEqual(["s", "a"]);
    expect(byId(merged, "s")?.severity).toBe("Medium");
    expect(merged.eventAliases?.a).toBeUndefined();
  });

  it("a correlation survivor another writer removed: the absorbed row is not lost", () => {
    const s = ev({ id: "s", timestamp: "2026-05-26T08:00:00Z" });
    const a = ev({ id: "a", timestamp: "2026-05-26T08:00:01Z" });
    const loaded = st([s, a]);
    const next = st([s], { eventAliases: { a: "s" } });
    const latest = st([a]);
    const merged = mergeConcurrentAdditions(loaded, next, latest);
    expect(ids(merged)).toEqual(["a"]);
    expect(merged.eventAliases?.a).toBeUndefined();
  });

  it("a correlation fold this run made, on rows nobody else touched, is kept", () => {
    const s = ev({ id: "s", timestamp: "2026-05-26T08:00:00Z" });
    const a = ev({ id: "a", timestamp: "2026-05-26T08:00:01Z" });
    const loaded = st([s, a]);
    const next = st([{ ...s, sources: ["x", "y"] }], { eventAliases: { a: "s" } });
    const latest = st([s, a]);
    const merged = mergeConcurrentAdditions(loaded, next, latest);
    expect(ids(merged)).toEqual(["s"]);
    expect(merged.eventAliases?.a).toBe("s");
  });

  // Review of #3205: the fold's OTHER end. The survivor is untouched in the store, but the row this run
  // absorbed into it was re-graded or removed meanwhile; synthesis's merged survivor carries the stale row.
  it("a row this run absorbed that another writer re-graded comes back with the new grade", () => {
    const s = ev({ id: "s", timestamp: "2026-05-26T08:00:00Z" });
    const a = ev({ id: "a", timestamp: "2026-05-26T08:00:01Z" });
    const loaded = st([s, a]);
    const next = st([{ ...s, sources: ["x", "y"], relatedFindingIds: ["f1"] }], { eventAliases: { a: "s" } });
    const latest = st([s, { ...a, severity: "Medium" }]);
    const merged = mergeConcurrentAdditions(loaded, next, latest);
    expect(ids(merged)).toEqual(["s", "a"]);
    expect(byId(merged, "a")?.severity).toBe("Medium");
    expect(byId(merged, "s")).toEqual({ ...s, relatedFindingIds: ["f1"] }); // the store's copy, not the stale merge
    expect(merged.eventAliases?.a).toBeUndefined();
  });

  it("undoes the whole survivor group when only one of the rows it absorbed changed", () => {
    const s = ev({ id: "s", timestamp: "2026-05-26T08:00:00Z" });
    const a = ev({ id: "a", timestamp: "2026-05-26T08:00:01Z" });
    const b = ev({ id: "b", timestamp: "2026-05-26T08:00:02Z" });
    const loaded = st([s, a, b]);
    const next = st([{ ...s, sources: ["x", "y", "z"] }], { eventAliases: { a: "s", b: "s" } });
    const latest = st([s, { ...a, severity: "Medium" }, b]);
    const merged = mergeConcurrentAdditions(loaded, next, latest);
    expect(ids(merged)).toEqual(["s", "a", "b"]);
    expect(byId(merged, "s")?.sources).toBeUndefined();
    expect(merged.eventAliases?.a).toBeUndefined();
    expect(merged.eventAliases?.b).toBeUndefined();
  });

  it("a row this run absorbed that another writer removed stays removed, and the survivor drops its merge", () => {
    const s = ev({ id: "s", timestamp: "2026-05-26T08:00:00Z" });
    const a = ev({ id: "a", timestamp: "2026-05-26T08:00:01Z", severity: "Info" });
    const loaded = st([s, a]);
    const next = st([{ ...s, sources: ["x", "y"] }], { eventAliases: { a: "s" } });
    const latest = st([s]);
    const merged = mergeConcurrentAdditions(loaded, next, latest);
    expect(ids(merged)).toEqual(["s"]);
    expect(byId(merged, "s")?.sources).toBeUndefined();
  });

  it("a row an import newly folded while synthesis ran is still dropped by the fold path", () => {
    const s = ev({ id: "s", timestamp: "2026-05-26T08:00:00Z" });
    const a = ev({ id: "a", timestamp: "2026-05-26T08:00:01Z" });
    const loaded = st([s, a]);
    const next = st([s, a]);
    const latest = st([s], { eventAliases: { a: "s" } });
    const merged = mergeConcurrentAdditions(loaded, next, latest);
    expect(ids(merged)).toEqual(["s"]);
    expect(merged.eventAliases?.a).toBe("s");
  });
});
