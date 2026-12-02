// #3235: the "Data leaving the network" report section and its template wiring.
import { describe, expect, it } from "vitest";
import { renderMarkdownReport } from "../../src/reports/markdown.js";
import { renderHtmlReport } from "../../src/reports/html.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { emptyReportMeta } from "../../src/reports/reportMeta.js";
import {
  BUILT_IN_REPORT_TEMPLATES,
  normalizeReportTemplate,
  normalizeSections,
  REPORT_SECTION_DEFS,
} from "../../src/reports/reportTemplate.js";
import { buildDataLeaving } from "../../src/analysis/dataLeaving.js";
import { projectByteRow, isByteRow } from "../../src/analysis/dataLeavingRows.js";
import type { ByteRow, DataLeavingSummary } from "../../src/analysis/dataLeavingTypes.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const HOSTILE = "evil|host`x`<script>alert(1)</script>";

const only = normalizeReportTemplate({
  id: "t",
  name: "data leaving only",
  sections: REPORT_SECTION_DEFS.map((s) => ({ key: s.key, enabled: s.key === "dataLeaving" })),
});

function flow(id: string, over: Partial<ForensicEvent>): ForensicEvent {
  return {
    id,
    timestamp: "2026-03-01T10:00:00Z",
    description: `flow ${id}`,
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    sources: ["VMConnection"],
    srcIp: "10.0.0.4",
    dstIp: "198.51.100.7",
    port: 443,
    transfer: { kind: "flow", onHost: true, sent: 2_097_152 },
    ...over,
  };
}

function summaryOf(events: ForensicEvent[], hosts: string[]): DataLeavingSummary {
  const rows = events.map((e) => projectByteRow(e, false)).filter((p): p is ByteRow => !!p && isByteRow(p));
  return buildDataLeaving({ rows, legacy: [], hosts, forensic: [] });
}

const md = (summary?: DataLeavingSummary): string =>
  renderMarkdownReport(
    emptyState("INC-1"),
    emptyReportMeta(),
    undefined,
    undefined,
    undefined,
    undefined,
    only,
    undefined,
    undefined,
    [],
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    summary,
  );

describe("dataLeaving report section (#3235)", () => {
  it("is on in Standard and Technical Detail, off in the Executive Brief, the hunt template and saved templates", () => {
    const enabled = (id: string) =>
      BUILT_IN_REPORT_TEMPLATES.find((t) => t.id === id)!.sections.find((s) => s.key === "dataLeaving")
        ?.enabled;
    expect(enabled("standard")).toBe(true);
    expect(enabled("technical-detailed")).toBe(true);
    expect(enabled("executive-brief")).toBe(false);
    expect(
      BUILT_IN_REPORT_TEMPLATES.filter((t) => /hunt/.test(t.id)).every(
        (t) => !t.sections.find((s) => s.key === "dataLeaving")?.enabled,
      ),
    ).toBe(true);
    expect(
      normalizeSections([{ key: "titlePage", enabled: true }]).find((s) => s.key === "dataLeaving")?.enabled,
    ).toBe(false);
  });

  it("renders nothing without a summary, so an export that does not compute it is unchanged", () => {
    expect(md()).not.toMatch(/Data leaving the network/);
  });

  it("states the total, the limit that keeps it honest, and the events behind each row", () => {
    const out = md(
      summaryOf([flow("e1", { asset: "lnx-app-02", processName: "curl" })], ["lnx-app-02", "DC-01"]),
    );
    expect(out).toMatch(/## Data leaving the network/);
    expect(out).toMatch(/2\.0 MB \(2097152 bytes\)/);
    expect(out).toMatch(/does not show what the data was/);
    expect(out).toMatch(/`e1`/);
    expect(out).toMatch(/\| DC-01 \| volume unknown, no byte telemetry imported \|/);
    expect(out).not.toMatch(/DC-01 \| 0 B/);
  });

  it("says the volume is unknown when nothing was imported", () => {
    expect(md(summaryOf([], ["DC-01"]))).toMatch(/No byte telemetry was imported/);
  });

  it("escapes an adversary-controlled host name in a table cell", () => {
    const out = md(summaryOf([flow("e2", { asset: HOSTILE })], []));
    expect(out).not.toContain("<script>");
    expect(out).not.toMatch(/\| evil\|host/);
  });

  it("travels through the HTML report too", () => {
    const html = renderHtmlReport(
      emptyState("INC-1"),
      emptyReportMeta(),
      undefined,
      undefined,
      undefined,
      undefined,
      only,
      undefined,
      undefined,
      null,
      undefined,
      summaryOf([flow("e3", { asset: "lnx-app-02" })], []),
    );
    expect(html).toMatch(/Data leaving the network/);
  });
});
