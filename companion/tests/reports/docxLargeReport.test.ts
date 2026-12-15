import { describe, it, expect } from "vitest";
import JSZip from "jszip";
import { Marked } from "marked";
import { Document, Packer, Table } from "docx";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import {
  DOCX_MAX_REPORT_LINES,
  DocxReportTooLargeError,
  renderDocxReportChecked,
  tokensToDocxChildren,
} from "../../src/reports/docx.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ReportWriter } from "../../src/reports/reportWriter.js";
import { createApp } from "../../src/server.js";
import { defaultReportTemplate } from "../../src/reports/reportTemplate.js";

// #3633: a large case's Word export died with "Maximum call stack size exceeded". The report's
// timeline table has one row per forensic event, and the docx library's Table constructor sized
// its grid with Math.max(...rows), which overflows the stack past ~100k rows. Same for any
// row-sized `push(...spread)` in the mapper. Content here is generated, never case data.

const BIG = 200_000;

function lex(md: string) {
  return new Marked({ gfm: true }).lexer(md);
}

function bigTableMarkdown(rows: number): string {
  const lines = ["| Time | Event |", "| --- | --- |"];
  for (let i = 0; i < rows; i++) lines.push(`| t${i} | e${i} |`);
  return lines.join("\n");
}

async function documentXml(md: string): Promise<string> {
  const doc = new Document({ sections: [{ children: tokensToDocxChildren(lex(md)) }] });
  const zip = await JSZip.loadAsync(await Packer.toBuffer(doc));
  return zip.file("word/document.xml")!.async("text");
}

describe("tokensToDocxChildren on a large report (#3633)", () => {
  it("builds a table with more rows than the call stack can take as arguments", () => {
    const children = tokensToDocxChildren(lex(bigTableMarkdown(BIG)));
    expect(children).toHaveLength(1);
    expect(children[0]).toBeInstanceOf(Table);
  }, 120_000);

  it("builds a bullet list with more items than the call stack can take as arguments", () => {
    const md = Array.from({ length: BIG }, (_, i) => `- item ${i}`).join("\n");
    expect(tokensToDocxChildren(lex(md))).toHaveLength(BIG);
  }, 120_000);

  it("builds a nested list with more child items than the call stack can take as arguments", () => {
    const nested = Array.from({ length: BIG }, (_, i) => `  - child ${i}`).join("\n");
    expect(tokensToDocxChildren(lex(`- parent\n${nested}`))).toHaveLength(BIG + 1);
  }, 120_000);

  it("keeps the table grid the library default gave: one 100-wide column per widest row", async () => {
    const xml = await documentXml("| A | B | C |\n| --- | --- | --- |\n| 1 | 2 | 3 |\n| 4 | 5 | 6 |");
    const grid = /<w:tblGrid>(.*?)<\/w:tblGrid>/.exec(xml)?.[1] ?? "";
    expect(grid.match(/<w:gridCol w:w="100"\/>/g)).toHaveLength(3);
    expect(grid.match(/<w:gridCol/g)).toHaveLength(3);
    expect(xml.match(/<w:tr>/g)).toHaveLength(3);
    expect(xml).toContain("<w:tblHeader/>");
  });
});

// A summary of one short paragraph per line pushes the canonical report past the line limit
// without building thousands of events.
function oversizedState(caseId: string) {
  const state = emptyState(caseId);
  state.lastSummary = Array.from({ length: DOCX_MAX_REPORT_LINES + 1 }, (_, i) => `Line ${i}.`).join("\n\n");
  return state;
}

describe("Word export size limit (#3633)", () => {
  it("refuses a report past the line limit with a message that names the other formats", async () => {
    const err = await renderDocxReportChecked(oversizedState("c1")).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DocxReportTooLargeError);
    expect((err as Error).message).toMatch(/too large for a Word export/);
    expect((err as Error).message).toMatch(/HTML or Markdown report/);
  }, 60_000);

  it("does not count the blank lines between paragraphs toward the limit", async () => {
    const state = emptyState("c1");
    const paragraphs = Math.floor(DOCX_MAX_REPORT_LINES / 2) + 100; // raw lines > limit, content lines < limit
    state.lastSummary = Array.from({ length: paragraphs }, (_, i) => `Line ${i}.`).join("\n\n");
    const { buffer } = await renderDocxReportChecked(state);
    expect(buffer.length).toBeGreaterThan(1024);
  }, 120_000);

  it("still builds a report under the limit", async () => {
    const { buffer } = await renderDocxReportChecked(emptyState("c1"));
    expect(buffer.length).toBeGreaterThan(1024);
  });

  it("answers 413 with the message, not a 500, on the route", async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-report-docx-413-"));
    const store = new CaseStore(root);
    const stateStore = new StateStore(store);
    const app = createApp(store, { stateStore, reportWriter: new ReportWriter(store, stateStore) });
    await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
    await stateStore.save(oversizedState("c1"));
    const res = await request(app).get("/cases/c1/report.docx");
    expect(res.status).toBe(413);
    expect(res.body.error).toMatch(/too large for a Word export/);
  }, 60_000);
});

// #3644: a timeline longer than the limit is refused before the Markdown is rendered. Each filtered
// forensic event is one timeline row, so the row count alone is a lower bound on the report's lines.
function manyEventsState(caseId: string, events: number) {
  const state = emptyState(caseId);
  state.forensicTimeline = Array.from({ length: events }, (_, i) => ({
    id: `evt-${i}`,
    timestamp: "2026-01-01T00:00:00Z",
    description: `synthetic event ${i}`,
    severity: "High" as const,
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  }));
  return state;
}

describe("Word export timeline backstop (#3644)", () => {
  it("refuses a timeline past the limit with the 'at least' message", async () => {
    const err = await renderDocxReportChecked(manyEventsState("c1", DOCX_MAX_REPORT_LINES + 1)).catch(
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(DocxReportTooLargeError);
    expect((err as Error).message).toMatch(/at least 50,001 lines/);
    expect((err as Error).message).toMatch(/HTML or Markdown report/);
  }, 60_000);

  it("does not apply when the template leaves the timeline out", async () => {
    const template = { ...defaultReportTemplate() };
    template.sections = template.sections.map((s) => (s.key === "timeline" ? { ...s, enabled: false } : s));
    const err = await renderDocxReportChecked(
      manyEventsState("c1", DOCX_MAX_REPORT_LINES + 1),
      undefined,
      undefined,
      template,
    ).catch((e: unknown) => e);
    // Other sections may still push it past the limit, but then only the exact post-render count decides.
    if (err instanceof Error) expect(err.message).not.toMatch(/at least/);
  }, 120_000);

  it("keeps the exact form for the post-render count", () => {
    expect(new DocxReportTooLargeError(60_000).message).toMatch(/\(60,000 lines;/);
    expect(new DocxReportTooLargeError(60_000, true).message).toMatch(/\(at least 60,000 lines;/);
  });
});
