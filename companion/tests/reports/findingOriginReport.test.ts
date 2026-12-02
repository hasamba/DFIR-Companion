import { describe, it, expect } from "vitest";
import { renderMarkdownReport } from "../../src/reports/markdown.js";
import { renderInteractiveHtmlReport } from "../../src/reports/interactiveHtml.js";
import { emptyReportMeta } from "../../src/reports/reportMeta.js";
import { defaultReportTemplate } from "../../src/reports/reportTemplate.js";
import { AI_ASSISTANCE_SENTENCE } from "../../src/reports/findingOrigin.js";
import { WAVES_FINDING_REASON } from "../../src/analysis/ruleFindingReasons.js";
import { emptyState, type Finding, type InvestigationState } from "../../src/analysis/stateTypes.js";

function finding(f: Partial<Finding>): Finding {
  return {
    id: "f1",
    severity: "High",
    title: "Encoded PowerShell",
    description: "An encoded command ran.",
    relatedIocs: [],
    mitreTechniques: [],
    sourceScreenshots: [],
    status: "open",
    firstSeen: "2026-01-01T00:00:00Z",
    lastUpdated: "2026-01-01T00:00:00Z",
    ...f,
  };
}

function stateOf(...findings: Finding[]): InvestigationState {
  return { ...emptyState("c1"), findings };
}

const RULE = finding({ id: "f-waves", title: "Waves", confidenceReason: WAVES_FINDING_REASON });
const AI = finding({ id: "f3", title: "Model conclusion", confidenceReason: "Two tools agree." });
const WATSON = finding({ id: "f-watson-1a2b3c4d", title: "Watson", author: "watson", approvedBy: "Dana" });
const AUTO = finding({
  id: "f-watson-9f8e7d6c",
  title: "Auto",
  author: "watson",
  approvedBy: "Watson (Auto)",
});
const ECHOED = finding({ id: "f-auto-e5", title: "Echoed", confidenceReason: "Model reason." });

/** The Markdown block of one finding: its heading up to the next heading. */
function block(md: string, id: string): string {
  const lines = md.split("\n");
  const start = lines.findIndex((l) => l.startsWith("#### ") && l.endsWith(`(${id})`));
  const end = lines.findIndex((l, i) => i > start && l.startsWith("#"));
  return lines.slice(start, end === -1 ? undefined : end).join("\n");
}

describe("Markdown report: per-finding origin (#3227)", () => {
  const md = renderMarkdownReport(stateOf(RULE, AI, WATSON, AUTO, ECHOED));

  it("labels each origin", () => {
    expect(block(md, "f-waves")).toContain("- Origin: Rule-based");
    expect(block(md, "f3")).toContain("- Origin: AI synthesis");
    expect(block(md, "f-watson-1a2b3c4d")).toContain("- Origin: Watson (analyst-approved)");
    expect(block(md, "f-watson-9f8e7d6c")).toContain("- Origin: Watson (Auto mode)");
  });

  it("prints no origin for a reserved id the case cannot prove a rule wrote", () => {
    expect(block(md, "f-auto-e5")).not.toContain("Origin:");
  });

  it("puts the origin after the description, so the description is not absorbed into the bullet", () => {
    const lines = block(md, "f3").split("\n");
    expect(lines.indexOf("An encoded command ran.")).toBeLessThan(lines.indexOf("- Origin: AI synthesis"));
  });

  it("never calls an Auto-applied Watson finding analyst-approved", () => {
    const b = block(md, "f-watson-9f8e7d6c");
    expect(b).toContain("- Added by Watson in Auto mode, without asking");
    expect(b).not.toContain("approved by Watson (Auto)");
    expect(b).not.toContain("analyst-approved");
  });
});

describe("Markdown report: AI-assistance disclaimer sentence (#3227)", () => {
  const meta = { ...emptyReportMeta(), includeDisclaimer: true };

  it("appears in 1.3 when an AI synthesis finding is in the report", () => {
    const md = renderMarkdownReport(stateOf(RULE, AI), meta);
    const at = md.indexOf("## 1.3 Disclaimer");
    expect(at).toBeGreaterThan(-1);
    expect(md.indexOf(AI_ASSISTANCE_SENTENCE)).toBeGreaterThan(at);
    expect(md.indexOf(AI_ASSISTANCE_SENTENCE)).toBeLessThan(md.indexOf("### 1.3.1"));
  });

  it("appears when only Watson findings show AI ran", () => {
    expect(renderMarkdownReport(stateOf(WATSON), meta)).toContain(AI_ASSISTANCE_SENTENCE);
  });

  it("is absent for a rule-only case", () => {
    const md = renderMarkdownReport(stateOf(RULE, ECHOED), meta);
    expect(md).toContain("## 1.3 Disclaimer");
    expect(md).not.toContain(AI_ASSISTANCE_SENTENCE);
  });

  it("is absent when the template leaves the findings section out", () => {
    const base = defaultReportTemplate();
    const template = {
      ...base,
      sections: base.sections.map((x) => (x.key === "investigation" ? { ...x, enabled: false } : x)),
    };
    const md = renderMarkdownReport(stateOf(AI), meta, undefined, undefined, undefined, undefined, template);
    expect(md).toContain("## 1.3 Disclaimer");
    expect(md).not.toContain(AI_ASSISTANCE_SENTENCE);
  });

  it("is absent when the disclaimer is switched off", () => {
    const md = renderMarkdownReport(stateOf(AI), { ...meta, includeDisclaimer: false });
    expect(md).not.toContain(AI_ASSISTANCE_SENTENCE);
  });
});

describe("Interactive HTML report: origin (#3227)", () => {
  const embedded = (html: string) => {
    const m = /window\.__DFIR_CASE__ = (.*?);<\/script>/s.exec(html);
    return JSON.parse(m![1]) as { findings: { id: string; origin?: string }[] };
  };

  it("carries the origin on each finding card, none when unproven", () => {
    const data = embedded(renderInteractiveHtmlReport(stateOf(RULE, AI, WATSON, AUTO, ECHOED)));
    const origin = (id: string) => data.findings.find((f) => f.id === id)?.origin;
    expect(origin("f-waves")).toBe("Rule-based");
    expect(origin("f3")).toBe("AI synthesis");
    expect(origin("f-watson-1a2b3c4d")).toBe("Watson (analyst-approved)");
    expect(origin("f-watson-9f8e7d6c")).toBe("Watson (Auto mode)");
    expect(origin("f-auto-e5")).toBeUndefined();
  });

  it("shows the AI-assistance sentence only when AI ran", () => {
    expect(renderInteractiveHtmlReport(stateOf(AI))).toContain(AI_ASSISTANCE_SENTENCE);
    expect(renderInteractiveHtmlReport(stateOf(RULE))).not.toContain(AI_ASSISTANCE_SENTENCE);
  });
});
