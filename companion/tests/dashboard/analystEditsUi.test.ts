import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

// #3215: the dashboard's analyst-edit marks, AI-version notes and question editor. Every string is
// case data, so each one must reach the page escaped. Synthetic data only.

interface Api {
  sectionEditNoteHtml(section: string, mark: unknown, text: string): string;
  questionEditNoteHtml(q: unknown): string;
  questionEditHtml(q: unknown): string;
  questionEditorOpen(id: string): boolean;
}

const doc = { addEventListener() {}, getElementById: () => ({ value: "c1" }) };
const api = (): Api =>
  loadDashboardModule<Api>("dashboard-analyst-edits.js", ["dashboard-escape.js"], { document: doc });
const EVIL = `<img src=x onerror=alert(1)>"'`;

describe("analyst-edit notes", () => {
  it("shows nothing for a section the analyst never edited", () => {
    expect(api().sectionEditNoteHtml("attack-path", undefined, "x")).toBe("");
  });

  it("shows who edited and when, escaped", () => {
    const html = api().sectionEditNoteHtml(
      "attack-path",
      { editedAt: "2026-12-01T10:00:00Z", editedBy: EVIL },
      "x",
    );
    expect(html).toContain("Edited by");
    expect(html).toContain("2026-12-01 10:00");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("AI has a newer version");
  });

  it("offers compare / use AI / keep mine with the shown AI text on the buttons, all escaped", () => {
    const html = api().sectionEditNoteHtml(
      "narrative",
      { editedAt: "2026-12-01T10:00:00Z", editedBy: "alice", aiVersion: EVIL },
      `mine ${EVIL}`,
    );
    expect(html).toContain("AI has a newer version");
    expect(html).toContain('data-act="analystEditCompare"');
    expect(html).toContain('data-decision="accept-ai"');
    expect(html).toContain('data-decision="keep-mine"');
    expect(html).not.toContain("<img");
    expect(html).not.toMatch(/data-ai-text="[^"]*"[^ >]/); // the attribute value cannot break out
  });

  it("a question note carries the AI status and answer for the decision", () => {
    const html = api().questionEditNoteHtml({
      id: "q1",
      status: "answered",
      answer: "VPN",
      analystEdit: {
        editedAt: "2026-12-01T10:00:00Z",
        editedBy: "alice",
        aiVersion: { status: "partial", answer: EVIL, pointer: "" },
      },
    });
    expect(html).toContain('data-kind="question"');
    expect(html).toContain('data-ai-status="partial"');
    expect(html).not.toContain("<img");
  });

  it("a question with no editor open shows the Edit button", () => {
    const a = api();
    expect(a.questionEditorOpen("q1")).toBe(false);
    expect(a.questionEditHtml({ id: "q1", status: "unknown", answer: "" })).toContain(
      'data-act="editQuestionAnswer"',
    );
  });
});
