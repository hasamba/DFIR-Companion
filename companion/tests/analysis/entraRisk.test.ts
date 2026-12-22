import { describe, it, expect } from "vitest";
import {
  backfillEntraRiskLeads,
  buildEntraRiskBlock,
  caseWindow,
  entraRiskRow,
  namesAccount,
  stampEntraRisk,
} from "../../src/analysis/entraRisk.js";
import { mapRiskyUser, monthFirstDates, riskDate } from "../../src/analysis/entraRiskRows.js";
import { parseCloudSnapshot } from "../../src/analysis/cloudSnapshotParse.js";
import { findingOriginLines, answerRiskNote } from "../../src/reports/findingOrigin.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";

const row = (o: Record<string, string>) => ({
  userprincipalname: "r.user@example.test",
  risklevel: "medium",
  riskstate: "atRisk",
  risklastupdateddatetime: "20/10/2026 8:40:00 PM",
  ...o,
});

const event = (id: string, description: string, timestamp: string, severity = "Low"): ForensicEvent => ({
  id,
  timestamp,
  description,
  severity: severity as ForensicEvent["severity"],
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});

const riskEvent = (id: string, o: Record<string, string> = {}): ForensicEvent => {
  const m = mapRiskyUser(row(o), false)!;
  return event(
    id,
    `Entra snapshot: ${m.subject} — ${m.summary}; state observed at collection; history unknown`,
    m.eventTime ?? "2026-10-22T00:00:00Z",
  );
};

const activity = event("a1", "attacker tool ran", "2026-10-20T20:00:00Z", "High");

const caseState = (...events: ForensicEvent[]): InvestigationState => ({
  ...emptyState("c1"),
  forensicTimeline: events,
});

const lead = (state: InvestigationState, scope = {}, markers = []) =>
  backfillEntraRiskLeads(state, { scope, markers, prior: [], timestamp: "2026-10-22T00:00:00Z" }).findings;

describe("risk export dates (#4012)", () => {
  it("reads day/month/year 12-hour UTC, and ISO", () => {
    expect(riskDate("3/11/2026 12:05:09 AM")).toBe("2026-11-03T00:05:09Z");
    expect(riskDate("3/11/2026 12:05:09 PM")).toBe("2026-11-03T12:05:09Z");
    expect(riskDate("20/10/2026 20:40")).toBe("2026-10-20T20:40:00Z");
    expect(riskDate("2026-10-20T20:40:00.000Z")).toBe("2026-10-20T20:40:00Z");
    expect(riskDate("31/02/2026 1:00:00 PM")).toBe("");
    expect(riskDate("yesterday")).toBe("");
  });

  it("switches to month-first only when the file cannot be day-first", () => {
    expect(monthFirstDates(["10/11/2026 1:00:00 PM"])).toBe(false);
    expect(monthFirstDates(["10/11/2026 1:00:00 PM", "10/20/2026 1:00:00 PM"])).toBe(true);
    const text = [
      "UserPrincipalName,RiskLevel,RiskState,RiskLastUpdatedDateTime",
      "r.user@example.test,low,atRisk,10/20/2026 8:40:00 PM",
    ].join("\n");
    const parsed = parseCloudSnapshot(text, { label: "x.csv", importedAt: "2026-10-22T00:00:00Z" });
    expect(parsed.events[0].timestamp).toBe("2026-10-20T20:40:00Z");
  });

  it("times a row with no date at collection", () => {
    expect(mapRiskyUser(row({ risklastupdateddatetime: "" }), false)?.eventTime).toBeUndefined();
  });
});

describe("reading a risk row back (#4012)", () => {
  it("reads the current state of a changed row, not the diff before it", () => {
    const e = event(
      "e1",
      'Entra snapshot: risky user r.user@example.test — state differs from the snapshot collected x: riskState "at risk" → "dismissed"; now: Entra risk: none, dismissed (adminDismissedAllRiskForUser), last updated 2026-10-21T00:00:00Z; state observed at collection; history unknown',
      "2026-10-21T00:00:00Z",
    );
    expect(entraRiskRow(e)).toMatchObject({ state: "dismissed", level: "none" });
  });

  it("ignores any other row that mentions Entra risk", () => {
    expect(entraRiskRow(event("e", "sign-in — Entra risk: high, at risk;", ""))).toBeNull();
  });
});

describe("naming an account (#4012)", () => {
  it.each([
    ["r.user@example.test signed in", true],
    ["the account R.User ran it.", true],
    ["EXAMPLE\\r.user logged on", true],
    ["dr.user logged on", false],
    ["r.users were listed", false],
    ["r.user@other.test signed in", false],
  ])("%s", (text, expected) => {
    expect(namesAccount(text, "r.user@example.test")).toBe(expected);
  });

  it("needs the full address for an ordinary word", () => {
    expect(namesAccount("the admin reset it", "admin@example.test")).toBe(false);
    expect(namesAccount("admin@example.test reset it", "admin@example.test")).toBe(true);
  });
});

describe("the at-risk lead (#4012)", () => {
  it("raises nothing outside the case window or with no window at all", () => {
    expect(lead(caseState(riskEvent("e1")))).toHaveLength(0);
    const old = riskEvent("e1", { risklastupdateddatetime: "1/09/2026 8:40:00 PM" });
    expect(lead(caseState(activity, old))).toHaveLength(0);
  });

  it("uses the analyst's scope when one is set", () => {
    const state = caseState(activity, riskEvent("e1"));
    expect(lead(state, { start: "2026-10-01T00:00:00Z", end: "2026-10-02T00:00:00Z" })).toHaveLength(0);
    expect(lead(state, { start: "2026-10-20T00:00:00Z" })).toHaveLength(1);
  });

  it("leaves snapshot rows out of the activity span", () => {
    const snapshot = event(
      "s",
      "M365 snapshot: rule — forwards; state observed at collection; history unknown",
      "2026-12-01T00:00:00Z",
      "High",
    );
    expect(caseWindow([snapshot], {})).toBeNull();
  });

  it.each([
    ["remediated", "userPassedMFADrivenByRiskBasedPolicy"],
    ["dismissed", "adminDismissedAllRiskForUser"],
    ["confirmedSafe", "none"],
  ])("raises nothing for %s risk", (riskstate, riskdetail) => {
    expect(lead(caseState(activity, riskEvent("e1", { riskstate, riskdetail })))).toHaveLength(0);
  });

  it("links the risk row and keeps an analyst's dismissal", () => {
    const state = caseState(activity, riskEvent("e1"));
    const first = backfillEntraRiskLeads(state, { scope: {}, markers: [], prior: [], timestamp: "t" });
    const id = first.findings[0].id;
    expect(first.forensicTimeline[1].relatedFindingIds).toEqual([id]);
    const prior = [{ ...first.findings[0], status: "dismissed" as const }];
    const next = backfillEntraRiskLeads(state, { scope: {}, markers: [], prior, timestamp: "t" });
    expect(next.findings[0].status).toBe("dismissed");
  });
});

describe("what the model and the analyst see (#4012)", () => {
  const events = [
    riskEvent("e1"),
    riskEvent("e2", { userprincipalname: "s.user@example.test", riskstate: "dismissed" }),
  ];

  it("lists open and closed risk apart for the model", () => {
    const block = buildEntraRiskBlock(events);
    expect(block.indexOf("r.user@example.test")).toBeGreaterThan(block.indexOf("AT RISK"));
    expect(block.indexOf("s.user@example.test")).toBeGreaterThan(block.indexOf("already closed"));
    expect(buildEntraRiskBlock([activity])).toBe("");
  });

  it("stamps findings and answers, clears a stale stamp, and prints both in the report", () => {
    const state: InvestigationState = {
      ...caseState(...events),
      findings: [
        { id: "f1", title: "s.user account used", description: "x", identityRisk: ["stale"] },
        { id: "f2", title: "other", description: "y", identityRisk: ["stale"] },
      ] as InvestigationState["findings"],
      keyQuestions: [{ id: "q", question: "who", status: "answered", answer: "r.user", pointer: "" }],
    };
    const next = stampEntraRisk(state);
    expect(next.findings[0].identityRisk?.[0]).toContain("Entra risk: medium, dismissed");
    expect(next.findings[1].identityRisk).toBeUndefined();
    expect(findingOriginLines(next.findings[0]).join("\n")).toContain("- Entra risk: medium, dismissed");
    expect(answerRiskNote(next.keyQuestions[0])).toContain("Entra risk: medium, at risk");
  });
});
