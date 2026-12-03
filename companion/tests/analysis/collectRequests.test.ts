import { describe, it, expect } from "vitest";
import {
  collectRequestText,
  importFormatHint,
  withoutInternalIds,
} from "../../src/analysis/collectRequestText.js";
import { collectRequestsView } from "../../src/analysis/collectRequests.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";

function ev(id: string, ts: string, description: string): ForensicEvent {
  return {
    id,
    timestamp: ts,
    description,
    severity: "Medium",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    sources: ["Microsoft 365"],
  };
}

function mailboxCase(): InvestigationState {
  const s = emptyState("c1");
  s.keyQuestions = [
    {
      id: "q_mail_rules",
      question: "Did the attacker create a mailbox rule to hide replies (see finding f3, event 2e7)?",
      status: "unknown",
      answer: "",
      pointer: "finding f3; event 2e7",
      collect: {
        host: "alice@example.test",
        logSource: "mailbox rules",
        expectedOutcome: "a New-InboxRule entry like the one in f3",
        windowStart: "2026-11-02T08:00:00.000Z",
        windowEnd: "2026-11-02T18:00:00.000Z",
        issuedAfterImportSeq: 1,
      },
    },
  ];
  return s;
}

describe("collectRequestText (#3231)", () => {
  it("has the claim, target, source and window, and no internal ids", () => {
    const [view] = collectRequestsView(mailboxCase(), []);
    const text = view.copyText;
    expect(text).toContain("Did the attacker create a mailbox rule to hide replies");
    expect(text).toContain("alice@example.test");
    expect(text).toMatch(/mailbox or account/i);
    expect(text).toContain("mailbox rules");
    expect(text).toContain("2026-11-02 08:00–18:00 UTC");
    expect(text).toContain("Microsoft 365 Unified Audit Log");
    for (const id of ["q_mail_rules", "f3", "2e7", "issuedAfterImportSeq"]) expect(text).not.toContain(id);
  });

  it("says the period is not specified when the request has none", () => {
    const s = mailboxCase();
    const { windowStart: _s, windowEnd: _e, ...rest } = s.keyQuestions[0].collect!;
    s.keyQuestions[0].collect = rest;
    const [view] = collectRequestsView(s, []);
    expect(view.copyText).toMatch(/Time window \(UTC\): not specified/);
    expect(view.copyText).not.toMatch(/everything/i);
  });

  it("strips event, finding, question and step ids", () => {
    expect(withoutInternalIds("see finding f3 and event 12e40 (q_lateral_movement, n2, f-auto-x)")).toBe(
      "see finding and event",
    );
  });

  it("names a format an importer takes", () => {
    expect(importFormatHint("Security.evtx 4624", "Windows.EventLogs.Evtx")).toMatch(
      /Event Viewer|evtx_dump/,
    );
    expect(importFormatHint("CloudTrail management events", undefined)).toMatch(/CloudTrail JSON/);
    expect(importFormatHint("something odd", undefined)).toMatch(/CSV or JSON/);
  });

  it("names a host target as a host", () => {
    const text = collectRequestText({
      claim: "Was there lateral movement onto DC01?",
      host: "DC01",
      logSource: "Security.evtx 4624/4672",
    });
    expect(text).toMatch(/Host: DC01/);
  });
});

describe("collectRequestsView (#3231)", () => {
  it("an export ending at 16:00 leaves the request partial with the missing two hours named", () => {
    const [view] = collectRequestsView(mailboxCase(), [
      ev("2e1", "2026-11-02T08:00:00Z", "New-InboxRule by alice@example.test"),
      ev("2e2", "2026-11-02T16:00:00Z", "New-InboxRule by alice@example.test"),
    ]);
    expect(view.status).toBe("partial");
    expect(view.missingText).toBe("16:00–18:00 UTC still missing");
    expect(view.copyText).toContain("Still missing: 16:00–18:00 UTC");
    expect(view.windowText).toBe("2026-11-02 08:00–18:00 UTC");
  });

  it("is open with nothing imported and satisfied when the window is covered", () => {
    expect(collectRequestsView(mailboxCase(), [])[0].status).toBe("open");
    const [done] = collectRequestsView(mailboxCase(), [
      ev("2e1", "2026-11-02T08:00:00Z", "New-InboxRule by alice@example.test"),
      ev("2e2", "2026-11-02T18:00:00Z", "Set-InboxRule by alice@example.test"),
    ]);
    expect(done.status).toBe("satisfied");
    expect(done.missingText).toBeUndefined();
  });
});

describe("withoutInternalIds on dedicated-importer ids (#3231)", () => {
  it("strips m12e4-style event ids", () => {
    expect(withoutInternalIds("seen in m12e4 and v3e1")).toBe("seen in and");
  });
});
