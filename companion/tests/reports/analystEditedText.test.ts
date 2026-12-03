import { describe, expect, it } from "vitest";
import { renderMarkdownReport } from "../../src/reports/markdown.js";
import { renderHtmlReport } from "../../src/reports/html.js";
import { emptyState, type InvestigationState } from "../../src/analysis/stateTypes.js";
import { editAnalystText } from "../../src/analysis/analystEdits.js";
import { editAnalystAnswer } from "../../src/analysis/timeline/analystQuestions.js";

// #3215: the report uses the analyst's text for edited sections, escapes it like any other free
// text, and says the text is the analyst's. Synthetic data only.

const AT = "2026-12-01T10:00:00.000Z";
const FORGED = "Intro line\n## 99 Forged Appendix\n<script>alert(1)</script>\n```\nrest";
const forgedHeading = /^ {0,3}#{1,6}\s+99 Forged Appendix/m;

function edited(): InvestigationState {
  let s: InvestigationState = {
    ...emptyState("c1"),
    attackerPath: "AI path",
    narrativeTimeline: "AI story",
    keyQuestions: [
      { id: "q1", question: "Initial access?", status: "partial", answer: "AI answer", pointer: "" },
    ],
  };
  s = editAnalystText(s, "attackerPath", "Analyst path: VPN then RDP.", "alice | ops", AT);
  s = editAnalystText(s, "narrativeTimeline", "Analyst story paragraph one.\n\nParagraph two.", "alice", AT);
  return {
    ...s,
    keyQuestions: editAnalystAnswer(s.keyQuestions, "q1", { answer: "VPN", status: "answered" }, "alice", AT),
  };
}

describe("Markdown report and analyst edits", () => {
  it("uses the analyst text, keeps paragraphs, and attributes the edit", () => {
    const md = renderMarkdownReport({
      ...edited(),
      analystEdits: {
        ...edited().analystEdits,
        attackerPath: { editedAt: AT, editedBy: "alice | ops", aiVersion: "AI v2" },
      },
    });
    expect(md).toContain("Analyst path: VPN then RDP.");
    expect(md).not.toContain("AI path");
    expect(md).not.toContain("AI v2");
    expect(md).toContain("Analyst story paragraph one.\n\nParagraph two.");
    expect(md).toContain("_Edited by the analyst (alice | ops, 2026-12-01)._");
    expect(md).toMatch(/\| VPN \(written by the analyst\) \|/);
  });

  it("an analyst-written section cannot forge a heading, a fence or live HTML", () => {
    const s = editAnalystText(edited(), "attackerPath", FORGED, "alice", AT);
    const md = renderMarkdownReport(editAnalystText(s, "narrativeTimeline", FORGED, "alice", AT));
    expect(md).not.toMatch(forgedHeading);
    expect(md).not.toMatch(/^```/m);
    expect(md).not.toContain("<script>");
    const html = renderHtmlReport(editAnalystText(s, "narrativeTimeline", FORGED, "alice", AT));
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).not.toMatch(/<h[1-6][^>]*>99 Forged Appendix/);
  });

  it("the same escaping holds for unmarked (AI) text", () => {
    const md = renderMarkdownReport({ ...emptyState("c1"), attackerPath: FORGED, narrativeTimeline: FORGED });
    expect(md).not.toMatch(forgedHeading);
    expect(md).not.toContain("<script>");
  });

  it("a section the analyst cleared says so instead of 'not generated'", () => {
    const md = renderMarkdownReport(editAnalystText(edited(), "narrativeTimeline", "", "alice", AT));
    expect(md).toContain("_The analyst left this section empty._");
    expect(md).not.toContain("Narrative not yet generated");
  });

  it("a name cannot carry markup into the attribution line", () => {
    const s = editAnalystText(edited(), "attackerPath", "x", "<img src=x onerror=alert(1)>", AT);
    expect(renderMarkdownReport(s)).toContain("(\\<img src=x onerror=alert(1)\\>, 2026-12-01)");
    expect(renderHtmlReport(s)).not.toMatch(/<img src=x/);
  });
});
