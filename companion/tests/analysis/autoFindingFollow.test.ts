// #3826: an auto finding (f-auto-*) whose rows are ALL covered by one AI finding follows that finding
// when the AI dismissed it (or rated it Low as benign), with a note naming it — and goes back the
// moment the AI finding is reopened. Synthetic tenant, app names and RFC 5737 addresses only.
import { describe, it, expect } from "vitest";
import { followCoveringFindings, followOf } from "../../src/analysis/autoFindingFollow.js";
import { backfillHighSeverityFindings } from "../../src/analysis/highSeverityFindings.js";
import { persistSynthesis } from "../../src/analysis/ai/synthesisPersist.js";
import type { StateStore } from "../../src/analysis/stateStore.js";
import {
  emptyState,
  type Finding,
  type ForensicEvent,
  type InvestigationState,
} from "../../src/analysis/stateTypes.js";

const AI_ID = "f12";

function ev(i: number, extra: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id: `e${String(i).padStart(3, "0")}`,
    timestamp: `2026-03-01T10:${String(i % 60).padStart(2, "0")}:00Z`,
    description: `Entra audit: Add service principal → Contoso Sample App ${i} (tenant 00000000-0000-4000-8000-000000000001, from 192.0.2.10)`,
    severity: "High",
    mitreTechniques: ["T1098"],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...extra,
  };
}

function autoFinding(e: ForensicEvent, over: Partial<Finding> = {}): Finding {
  return {
    id: `f-auto-${e.id}`,
    severity: "High",
    confidence: 100,
    title: e.description.slice(0, 60),
    description: `${e.description} (auto-flagged from a High-severity artifact row that had no finding).`,
    relatedIocs: [],
    mitreTechniques: ["T1098"],
    sourceScreenshots: [],
    firstSeen: e.timestamp,
    lastUpdated: e.timestamp,
    status: "open",
    ...over,
  };
}

function aiFinding(eventIds: string[], over: Partial<Finding> = {}): Finding {
  return {
    id: AI_ID,
    severity: "Info",
    confidence: 80,
    title: "First-party service principals provisioned during tenant setup",
    description: "Benign onboarding of first-party apps while features were enabled.",
    relatedIocs: [],
    mitreTechniques: [],
    relatedEventIds: eventIds,
    sourceScreenshots: [],
    firstSeen: "2026-03-01T10:00:00Z",
    lastUpdated: "2026-03-01T10:00:00Z",
    status: "dismissed",
    ...over,
  };
}

// 50 High Entra rows, one auto finding per row (the event side carries the link, as the backfill
// writes it), and one AI finding citing every row.
function caseWith(n: number, ai: Partial<Finding> = {}, cited?: string[]): InvestigationState {
  const events = Array.from({ length: n }, (_, i) => ev(i + 1));
  const state = emptyState("c1");
  return {
    ...state,
    forensicTimeline: events.map((e) => ({ ...e, relatedFindingIds: [`f-auto-${e.id}`] })),
    findings: [...events.map((e) => autoFinding(e)), aiFinding(cited ?? events.map((e) => e.id), ai)],
  };
}

const autos = (s: InvestigationState): Finding[] => s.findings.filter((f) => f.id.startsWith("f-auto-"));

describe("followCoveringFindings (#3826)", () => {
  it("dismisses every auto finding an AI-dismissed finding covers, with a note naming it", () => {
    const out = followCoveringFindings(caseWith(50));
    expect(autos(out)).toHaveLength(50);
    for (const f of autos(out)) {
      expect(f.status).toBe("dismissed");
      expect(f.description).toContain(AI_ID);
      expect(f.description).toContain("First-party service principals provisioned during tenant setup");
      expect(followOf(f)).toMatchObject({ findingId: AI_ID, fromStatus: "open", fromSeverity: "High" });
    }
    // The evidence stays: nothing removed, the AI finding untouched, every row still linked.
    expect(out.findings).toHaveLength(51);
    expect(out.findings.find((f) => f.id === AI_ID)?.status).toBe("dismissed");
    expect(out.forensicTimeline.every((e) => e.relatedFindingIds.length === 1)).toBe(true);
  });

  it("leaves an auto finding with one row outside the AI finding open", () => {
    const base = caseWith(3, {}, ["e001", "e002", "e003"]);
    const extra = ev(4);
    const state: InvestigationState = {
      ...base,
      // f-auto-e001 now groups e001 AND e004; the AI finding never cites e004.
      forensicTimeline: [...base.forensicTimeline, { ...extra, relatedFindingIds: ["f-auto-e001"] }],
    };
    const out = followCoveringFindings(state);
    const byId = new Map(out.findings.map((f) => [f.id, f]));
    expect(byId.get("f-auto-e001")?.status).toBe("open");
    expect(byId.get("f-auto-e001")?.description).not.toContain(AI_ID);
    expect(followOf(byId.get("f-auto-e001")!)).toBeUndefined();
    expect(byId.get("f-auto-e002")?.status).toBe("dismissed");
  });

  it("reopens the auto findings when the AI finding is reopened", () => {
    const followed = followCoveringFindings(caseWith(50));
    const reopened: InvestigationState = {
      ...followed,
      findings: followed.findings.map((f) =>
        f.id === AI_ID ? { ...f, status: "open", severity: "High" } : f,
      ),
    };
    const out = followCoveringFindings(reopened);
    const original = caseWith(50);
    for (const f of autos(out)) {
      const before = original.findings.find((o) => o.id === f.id)!;
      expect(f).toEqual(before);
    }
  });

  it("follows an AI finding rated Low as benign by lowering severity, and keeps the status", () => {
    const out = followCoveringFindings(caseWith(5, { status: "open", severity: "Low" }));
    for (const f of autos(out)) {
      expect(f.status).toBe("open");
      expect(f.severity).toBe("Low");
      expect(f.description).toContain(AI_ID);
    }
    const raised = followCoveringFindings({
      ...out,
      findings: out.findings.map((f) => (f.id === AI_ID ? { ...f, severity: "Medium" } : f)),
    });
    for (const f of autos(raised)) expect(f.severity).toBe("High");
  });

  it("does not follow an AI finding that is open at Medium or above", () => {
    const out = followCoveringFindings(caseWith(3, { status: "open", severity: "Medium" }));
    for (const f of autos(out)) {
      expect(f.status).toBe("open");
      expect(f.severity).toBe("High");
    }
  });

  it("never touches a Critical auto finding or one that is not open", () => {
    const base = caseWith(3);
    const state: InvestigationState = {
      ...base,
      findings: base.findings.map((f) =>
        f.id === "f-auto-e001"
          ? { ...f, severity: "Critical" as const }
          : f.id === "f-auto-e002"
            ? { ...f, status: "confirmed" as const }
            : f,
      ),
    };
    const byId = new Map(followCoveringFindings(state).findings.map((f) => [f.id, f]));
    expect(byId.get("f-auto-e001")?.status).toBe("open");
    expect(byId.get("f-auto-e002")?.status).toBe("confirmed");
    expect(byId.get("f-auto-e003")?.status).toBe("dismissed");
  });

  it("ignores a deterministic finding as the coverer", () => {
    const base = caseWith(2);
    const state: InvestigationState = {
      ...base,
      findings: base.findings.map((f) => (f.id === AI_ID ? { ...f, id: "f-gap-e001-e002" } : f)),
    };
    for (const f of autos(followCoveringFindings(state))) expect(f.status).toBe("open");
  });

  it("is idempotent", () => {
    const once = followCoveringFindings(caseWith(4));
    expect(followCoveringFindings(once)).toEqual(once);
  });
});

describe("backfill re-mint does not keep a follow dismissal as the analyst's (#3826)", () => {
  it("re-mints a followed auto finding open, so the follow pass decides again", () => {
    const followed = followCoveringFindings(caseWith(1));
    const prior = new Map(autos(followed).map((f) => [f.id, f] as const));
    const fresh: InvestigationState = {
      ...emptyState("c1"),
      forensicTimeline: [ev(1)],
    };
    const out = backfillHighSeverityFindings(fresh, new Set(["e001"]), "2026-03-02T00:00:00Z", prior);
    expect(out.findings.find((f) => f.id === "f-auto-e001")?.status).toBe("open");
  });
});

describe("persistSynthesis applies the follow pass last (#3826)", () => {
  it("saves the auto findings dismissed behind the AI finding", async () => {
    const loaded = emptyState("c1");
    let current: InvestigationState = loaded;
    const store = {
      load: async () => current,
      save: async (s: InvestigationState) => {
        current = s;
      },
    } as unknown as StateStore;
    const out = await persistSynthesis({ opts: { stateStore: store } }, "c1", {
      loaded,
      next: caseWith(3),
      findingsDiff: { added: [], removed: [], severityChanged: [] },
    });
    for (const f of autos(out)) expect(f.status).toBe("dismissed");
    expect(autos(current).every((f) => f.status === "dismissed")).toBe(true);
  });
});
