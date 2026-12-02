import { describe, it, expect } from "vitest";
import {
  AI_ASSISTANCE_SENTENCE,
  aiAnalysisRan,
  findingOrigin,
  findingOriginLabel,
  findingOriginLine,
} from "../../src/reports/findingOrigin.js";
import {
  AUTO_FINDING_REASON_LEAD,
  DEFENDER_FINDING_REASON,
  GAP_FINDING_REASON,
  HOST_HISTORY_FINDING_REASON,
  SCRIPT_C2_FINDING_REASON,
  SCRIPT_COMMAND_FINDING_REASON,
  WAVES_FINDING_REASON,
} from "../../src/analysis/ruleFindingReasons.js";
import { backfillHighSeverityFindings } from "../../src/analysis/highSeverityFindings.js";
import { mergeDelta } from "../../src/analysis/stateMerge.js";
import { deltaSchema } from "../../src/analysis/responseSchema.js";
import { emptyState, type Finding, type ForensicEvent } from "../../src/analysis/stateTypes.js";

function finding(f: Partial<Finding>): Finding {
  return {
    id: "f1",
    severity: "High",
    title: "t",
    description: "d",
    relatedIocs: [],
    mitreTechniques: [],
    sourceScreenshots: [],
    status: "open",
    firstSeen: "2026-01-01T00:00:00Z",
    lastUpdated: "2026-01-01T00:00:00Z",
    ...f,
  };
}

const MODEL_REASON = "Two tools saw the same encoded command on one host.";

describe("findingOrigin: Rule-based", () => {
  const cases: [string, string][] = [
    [
      "f-auto-e5",
      `${AUTO_FINDING_REASON_LEAD} High event — a graded artifact row is treated as a confirmed finding.`,
    ],
    ["f-defender-abc", DEFENDER_FINDING_REASON],
    ["f-cmd-7e2", SCRIPT_COMMAND_FINDING_REASON],
    ["f-c2cfg-2e71", SCRIPT_C2_FINDING_REASON],
    ["f-waves", WAVES_FINDING_REASON],
    ["f-gap-a9-b0", GAP_FINDING_REASON],
    ["f-gap-host-history", HOST_HISTORY_FINDING_REASON],
  ];
  for (const [id, reason] of cases) {
    it(`${id} with its rule's reason is Rule-based`, () => {
      expect(findingOriginLabel(finding({ id, confidenceReason: reason }))).toBe("Rule-based");
    });
  }

  it("stays Rule-based after grading appended a cap to the reason", () => {
    const f = finding({
      id: "f-gap-a9-b0",
      confidenceReason: `${GAP_FINDING_REASON} | capped: single-source, uncorroborated`,
    });
    expect(findingOrigin(f)).toBe("rule");
  });

  it("labels the real f-auto backfill output Rule-based", () => {
    const ev: ForensicEvent = {
      id: "e5",
      timestamp: "2026-01-01T00:00:00Z",
      description: "Mimikatz sekurlsa::logonpasswords on WS1.",
      severity: "High",
      mitreTechniques: ["T1003.001"],
      relatedFindingIds: [],
      sourceScreenshots: [],
    };
    const state = { ...emptyState("c1"), forensicTimeline: [ev] };
    const out = backfillHighSeverityFindings(state, new Set(["e5"]), "2026-01-02T00:00:00Z");
    expect(out.findings).toHaveLength(1);
    expect(findingOriginLabel(out.findings[0])).toBe("Rule-based");
  });

  it("labels nothing when the backfill copied an AI-written event's text", () => {
    const ev: ForensicEvent = {
      id: "mcp-1234-e1",
      timestamp: "2026-01-01T00:00:00Z",
      description: "Agent says: injected code in lsass.",
      severity: "High",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
    };
    const state = { ...emptyState("c1"), forensicTimeline: [ev] };
    const out = backfillHighSeverityFindings(state, new Set([ev.id]), "2026-01-02T00:00:00Z");
    expect(out.findings).toHaveLength(1);
    expect(findingOrigin(out.findings[0])).toBeNull();
  });

  it("an adopted second-opinion finding (so:…) gets no label: the saved record keeps no reason", () => {
    expect(
      findingOrigin(finding({ id: "so:mimikatz", confidenceReason: DEFENDER_FINDING_REASON })),
    ).toBeNull();
  });

  it("a reason saved before this version proves nothing (an extraction may have kept it)", () => {
    const legacy =
      "Deterministic backfill of an uncovered High event — a graded artifact row is treated as a confirmed finding.";
    expect(findingOrigin(finding({ id: "f-auto-e5", confidenceReason: legacy }))).toBeNull();
  });
});

describe("findingOrigin: a reserved id the model rewrote gets no label", () => {
  it("an echoed f-auto id with the model's own reason", () => {
    expect(findingOrigin(finding({ id: "f-auto-e5", confidenceReason: MODEL_REASON }))).toBeNull();
    expect(findingOriginLine(finding({ id: "f-auto-e5", confidenceReason: MODEL_REASON }))).toBeNull();
  });

  it("an echoed f-waves / f-gap id with no reason at all (an older case, or a model rewrite)", () => {
    expect(findingOrigin(finding({ id: "f-waves" }))).toBeNull();
    expect(findingOrigin(finding({ id: "f-gap-a-b" }))).toBeNull();
  });

  it("a model reason that merely starts with the word Deterministic", () => {
    expect(
      findingOrigin(
        finding({ id: "f-auto-e5", confidenceReason: "Deterministic evidence: two tools agree." }),
      ),
    ).toBeNull();
  });

  it("an incremental model update that omits a reason drops the rule's reason, so no Rule-based label", () => {
    const ruled = finding({
      id: "f-auto-e5",
      confidenceReason: `${AUTO_FINDING_REASON_LEAD} High event — a graded artifact row is treated as a confirmed finding.`,
    });
    const state = { ...emptyState("c1"), findings: [ruled] };
    const delta = deltaSchema.parse({
      findings: [
        {
          id: "f-auto-e5",
          severity: "Critical",
          title: "Model retitled",
          description: "Model prose",
          relatedIocs: [],
          mitreTechniques: [],
          status: "open",
        },
      ],
      iocs: [],
      forensicEvents: [],
      threadsOpened: [],
      threadsClosed: [],
      mitreTechniques: [],
      timelineNote: "",
      summary: "",
    });
    const next = mergeDelta(state, delta, {
      windowSequence: 1,
      timestamp: "2026-01-02T00:00:00Z",
      sourceScreenshots: [],
    });
    const f = next.findings.find((x) => x.id === "f-auto-e5")!;
    expect(f.title).toBe("Model retitled");
    expect(f.confidenceReason).toBeUndefined();
    expect(findingOrigin(f)).toBeNull();
  });
});

describe("findingOrigin: AI synthesis", () => {
  it("a model finding id", () => {
    expect(findingOriginLabel(finding({ id: "f3", confidenceReason: MODEL_REASON }))).toBe("AI synthesis");
  });

  it("a forged reserved id renamed into f-model-", () => {
    expect(
      findingOrigin(finding({ id: "f-model-f-auto-e5", confidenceReason: DEFENDER_FINDING_REASON })),
    ).toBe("ai");
  });

  it("an MCP-agent finding (an AI agent's output, not an import)", () => {
    expect(findingOrigin(finding({ id: "mcp-1234-f1" }))).toBe("ai");
  });

  it("an adopted second-opinion model finding gets no label either", () => {
    expect(findingOrigin(finding({ id: "so:lateral-movement", confidenceReason: MODEL_REASON }))).toBeNull();
  });

  it("prints the origin as a Markdown bullet", () => {
    expect(findingOriginLine(finding({ id: "f3" }))).toBe("- Origin: AI synthesis");
  });
});

describe("findingOrigin: Watson", () => {
  it("an analyst-applied Watson finding", () => {
    const f = finding({ id: "f-watson-1a2b3c4d", author: "watson", approvedBy: "Dana" });
    expect(findingOriginLabel(f)).toBe("Watson (analyst-approved)");
  });

  it("an older Watson finding with no recorded name (applied by an analyst)", () => {
    expect(findingOrigin(finding({ id: "f-watson-1a2b3c4d", author: "watson" }))).toBe("watson");
  });

  it("a Watson finding Auto mode applied is never called analyst-approved", () => {
    const f = finding({ id: "f-watson-1a2b3c4d", author: "watson", approvedBy: "Watson (Auto)" });
    expect(findingOriginLabel(f)).toBe("Watson (Auto mode)");
  });

  it("identifies Watson by author, not by the id prefix", () => {
    expect(findingOrigin(finding({ id: "f-watson-1a2b3c4d" }))).toBeNull();
  });
});

describe("aiAnalysisRan", () => {
  it("is false for a rule-only case", () => {
    expect(aiAnalysisRan([finding({ id: "f-waves", confidenceReason: WAVES_FINDING_REASON })])).toBe(false);
    expect(aiAnalysisRan([])).toBe(false);
  });

  it("is false when the only findings carry no label", () => {
    expect(aiAnalysisRan([finding({ id: "f-auto-e5", confidenceReason: MODEL_REASON })])).toBe(false);
  });

  it("is true with an AI synthesis finding", () => {
    expect(aiAnalysisRan([finding({ id: "f3" })])).toBe(true);
  });

  it("is true with a Watson finding (Watson is an AI assistant)", () => {
    expect(aiAnalysisRan([finding({ id: "f-watson-1", author: "watson", approvedBy: "Dana" })])).toBe(true);
  });

  it("carries the approved sentence verbatim", () => {
    expect(AI_ASSISTANCE_SENTENCE).toBe("Findings marked AI synthesis were produced with AI assistance.");
  });
});

describe("an incremental update that keeps the rule's text keeps its label", () => {
  it("a status-only update with the same title and description", () => {
    const reason = `${AUTO_FINDING_REASON_LEAD} High event.`;
    const ruled = finding({
      id: "f-auto-e5",
      title: "Same",
      description: "Same text",
      confidenceReason: reason,
    });
    const delta = deltaSchema.parse({
      findings: [
        {
          id: "f-auto-e5",
          severity: "High",
          title: "Same",
          description: "Same text",
          relatedIocs: [],
          mitreTechniques: [],
          status: "confirmed",
        },
      ],
      iocs: [],
      forensicEvents: [],
      threadsOpened: [],
      threadsClosed: [],
      mitreTechniques: [],
      timelineNote: "",
      summary: "",
    });
    const next = mergeDelta({ ...emptyState("c1"), findings: [ruled] }, delta, {
      windowSequence: 1,
      timestamp: "2026-01-02T00:00:00Z",
      sourceScreenshots: [],
    });
    expect(findingOrigin(next.findings[0])).toBe("rule");
  });
});
