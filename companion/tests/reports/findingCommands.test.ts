import { describe, expect, it } from "vitest";
import { createAnonymizer } from "../../src/analysis/anonymize.js";
import { applyAnonDeep } from "../../src/analysis/redactedExport.js";
import { emptyState, type Finding, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { findingCommandsMd } from "../../src/reports/mdText.js";
import { renderInteractiveHtmlReport } from "../../src/reports/interactiveHtml.js";
import { renderMarkdownReport } from "../../src/reports/markdown.js";
import { emptyReportMeta } from "../../src/reports/reportMeta.js";

// #4153: a finding lists its own commands, read from the rows it cites. Synthetic data only.

const ev = (i: number, over: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id: `e${i}`,
  timestamp: `2026-01-01T10:${String(i).padStart(2, "0")}:00Z`,
  description: "A service started a command shell",
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "WS-SYN-01",
  commandLine: `tool${i}.exe --run`,
  ...over,
});
const finding = (relatedEventIds: string[]): Finding => ({
  id: "f1",
  severity: "High",
  title: "Commands from a service",
  description: "d",
  relatedIocs: [],
  relatedEventIds,
  sourceScreenshots: [],
  mitreTechniques: [],
  firstSeen: "2026-01-01T10:00:00Z",
  lastUpdated: "2026-01-01T10:00:00Z",
  status: "open",
});
const many = Array.from({ length: 15 }, (_, i) => ev(i));
const byId = (rows: ForensicEvent[]) => new Map(rows.map((e) => [e.id, e] as const));
const stateWith = (rows: ForensicEvent[], f: Finding) => ({
  ...emptyState("c1"),
  forensicTimeline: rows,
  findings: [f],
});

describe("findingCommandsMd (#4153)", () => {
  it("lists twelve commands in time order and counts the rest", () => {
    const lines = findingCommandsMd(many.map((e) => e.id).reverse(), byId(many));
    expect(lines[0]).toBe("- Commands in this finding:");
    expect(lines[1]).toBe("  - ` tool0.exe --run `");
    expect(lines).toHaveLength(14);
    expect(lines[13]).toBe("  - … and 3 more");
  });

  it("lists a repeated command once and keeps letter case apart", () => {
    const rows = ["tool.exe  -a", "tool.exe -a", "tool.exe -A"].map((commandLine, i) =>
      ev(i, { commandLine }),
    );
    expect(findingCommandsMd(["e0", "e1", "e2"], byId(rows))).toEqual([
      "- Commands in this finding:",
      "  - ` tool.exe -a `",
      "  - ` tool.exe -A `",
    ]);
  });

  it("gives nothing when no cited row has a command, or when the row is not in the report", () => {
    expect(findingCommandsMd(["e0"], byId([ev(0, { commandLine: undefined })]))).toEqual([]);
    expect(findingCommandsMd(["hidden"], byId([ev(0)]))).toEqual([]);
  });

  it("keeps an attacker's backticks and line breaks inside one code span, and clips a long command", () => {
    const rows = [
      ev(0, { commandLine: "echo `x`\n## 5 Conclusion" }),
      ev(1, { commandLine: "a ".repeat(900) }),
    ];
    const lines = findingCommandsMd(["e0", "e1"], byId(rows));
    expect(lines[1]).toBe("  - `` echo `x` ## 5 Conclusion ``");
    expect(lines[2].length).toBeLessThan(330);
    expect(lines[2]).toContain(" … ");
  });
});

describe("the reports list a finding's commands (#4153)", () => {
  it("in the Markdown report, by the finding's citations or the rows' own links", () => {
    const cited = renderMarkdownReport(stateWith([ev(0)], finding(["e0"])), emptyReportMeta());
    expect(cited).toContain("- Commands in this finding:\n  - ` tool0.exe --run `");
    const linked = stateWith([ev(0, { relatedFindingIds: ["f1"] })], finding([]));
    expect(renderMarkdownReport(linked, emptyReportMeta())).toContain("  - ` tool0.exe --run `");
  });

  it("in the interactive report, defanged, with a count past twelve", () => {
    const rows = many.map((e) => ({ ...e, commandLine: `tool${e.id}.exe http://files.example.com/x` }));
    const html = renderInteractiveHtmlReport(
      stateWith(rows, finding(rows.map((e) => e.id))),
      null,
      emptyReportMeta(),
    );
    expect(html).toContain("Commands in this finding: ");
    expect(html).toContain("toole0.exe hxxp://");
    expect(html).toContain("… and 3 more");
    expect(html).not.toContain("toole12.exe");
    expect(html).not.toContain("http://files.example.com");
  });

  it("with masked values in the redacted copy, whose state is masked before it is rendered", () => {
    const anon = createAnonymizer(
      {
        enabled: true,
        redactSecrets: true,
        maskPublicIps: false,
        categories: {
          IP: true,
          EMAIL: true,
          USER: true,
          HOST: true,
          DOMAIN: true,
          PATH: true,
          CMD: true,
          REG: true,
          CARD: true,
          PHONE: true,
          NATID: true,
        },
      },
      { hosts: ["srv-syn-07"], accounts: [], usernames: [], internalDomains: [] },
    );
    const row = ev(0, { commandLine: "tool.exe --host srv-syn-07 --password=Synth3ticValue" });
    const state = applyAnonDeep(stateWith([row], finding(["e0"])), (s) => anon.apply(s));
    const md = renderMarkdownReport(state, emptyReportMeta());
    expect(md).toContain("Commands in this finding");
    expect(md).not.toContain("srv-syn-07");
    expect(md).not.toContain("Synth3ticValue");
  });
});
