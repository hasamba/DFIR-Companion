import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { renderReportContents } from "../../src/reports/reportContents.js";
import { emptyReportMeta } from "../../src/reports/reportMeta.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";
import { buildAssetGraph } from "../../src/analysis/assetGraph.js";
import { applyAssetOverrides, emptyOverrides } from "../../src/analysis/assetOverrides.js";
import { buildLateralPaths, type LateralPath } from "../../src/analysis/evidenceGraph.js";
import type { SynthesisCoverage, ModelPerfSnapshot } from "../../src/analysis/synthMeta.js";
import { SynthMetaStore } from "../../src/analysis/synthMeta.js";
import { ComplianceControlStore } from "../../src/analysis/complianceControl.js";
import { LateralPathDismissStore } from "../../src/analysis/lateralPathDismiss.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ReportWriter } from "../../src/reports/reportWriter.js";

// #3898: report.html is rendered from the same canonical Markdown as report.md, but it used to pass
// `undefined` for the second-look leads, coverage, lateral paths, model performance and compliance
// filter. So the HTML (and the PDF printed from it, and the redacted package's HTML) listed every
// compliance framework, dropped the open collection leads and brought dismissed lateral chains back.
//
// A future renderMarkdownReport slot must be threaded through renderHtmlReport too: this test
// compares counts across the two formats, so a slot added to one and not the other turns it red.

const NOW = "2026-05-20T08:00:00Z";
const LEAD = "LEADMARK1 collect the VPN appliance config";
const MODEL = "MODELMARK1/test-model";
const FRAMEWORKS = ["PCI-DSS", "HIPAA", "ISO 27001", "NIST 800-53", "GDPR"];
const DISMISSED_ROUTE = "HOST-SRC → HOST-B";
const KEPT_ROUTE = "HOST-SRC → HOST-A";
const COVERAGE_HEADING = "Synthesis coverage";
const MODEL_HEADING = "Model performance";

function ev(p: Partial<ForensicEvent> & { id: string }): ForensicEvent {
  return {
    timestamp: NOW,
    description: "",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...p,
  };
}

const logonFrom = (id: string, source: string, target: string, timestamp: string) =>
  ev({
    id,
    asset: target,
    timestamp,
    description: `Windows Security Successful logon (EID 4624) - CORP\\ops - LogonType=3 - WorkstationName=${source} @ ${target} [Network]`,
  });

function caseState(caseId = "c1"): InvestigationState {
  const s = emptyState(caseId);
  s.findings.push({
    id: "f1",
    severity: "High",
    title: "Remote code execution via VPN",
    description: "d",
    relatedIocs: [],
    sourceScreenshots: [],
    mitreTechniques: ["T1486", "T1078", "T1003", "T1048"],
    firstSeen: NOW,
    lastUpdated: NOW,
    status: "confirmed",
  });
  s.forensicTimeline.push(
    ev({ id: "s0", asset: "HOST-SRC", description: "PsExec.exe started" }),
    logonFrom("la", "HOST-SRC", "HOST-A", "2026-05-20T09:00:00Z"),
    logonFrom("lb", "HOST-SRC", "HOST-B", "2026-05-20T09:30:00Z"),
  );
  return s;
}

const coverage: SynthesisCoverage = {
  inWindow: 9,
  considered: 7,
  omittedBudget: 2,
  omittedLegitimate: 0,
  omittedScope: 0,
  omittedHighSeverity: 0,
  groupEntries: 0,
  groupedEvents: 0,
  omittedInfo: 0,
  omittedCloudOperations: 0,
  periodMediumCut: null,
  foldedCopies: 0,
  busyPeriodStart: "",
  busyPeriodEnd: "",
  busyPeriodReason: "",
  sentInBusyPeriod: 0,
  sentOutsideBusyPeriod: 0,
  signInSeatsOutsideBusyPeriod: 0,
  promptTokensEstimate: 0,
};
const modelPerf: ModelPerfSnapshot = { synthModel: MODEL, findingsCount: 1 };

const count = (text: string, needle: string) => text.split(needle).length - 1;

// The report body only: the two SVGs html.ts appends draw host names the Markdown never carries.
function htmlBody(html: string): string {
  const cut = [html.indexOf("<h2>Asset–IoC Graph</h2>"), html.indexOf("<h2>Timeline Swimlane</h2>")].filter(
    (i) => i !== -1,
  );
  return cut.length ? html.slice(0, Math.min(...cut)) : html;
}

function withoutDismissed(paths: LateralPath[]): LateralPath[] {
  return paths.filter((p) => !p.hostIds.some((h) => h.toLowerCase().includes("host-b")));
}

// Both hops stay in the hop table; the dismissed chain leaves only the paths table.
function expectDismissedInMarkdown(markdown: string): void {
  expect(count(markdown, KEPT_ROUTE)).toBe(2);
  expect(count(markdown, DISMISSED_ROUTE)).toBe(1);
}

function expectParity(markdown: string, html: string, markers: string[]): void {
  const body = htmlBody(html);
  for (const marker of markers) {
    expect(count(body, marker), marker).toBe(count(markdown, marker));
  }
}

describe("report.html carries what report.md carries (#3898)", () => {
  it("honours the compliance filter and carries leads, footnotes and lateral dismissals", () => {
    const state = caseState();
    const lateralPaths = withoutDismissed(buildLateralPaths(state));
    expect(lateralPaths.length).toBeGreaterThan(0);
    const out = renderReportContents(
      state,
      emptyReportMeta(),
      undefined,
      buildAssetGraph(state),
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      [LEAD],
      coverage,
      lateralPaths,
      modelPerf,
      { frameworks: ["GDPR"] },
    );
    // The markers really are in report.md, so equal counts below are not 0 === 0.
    for (const marker of ["LEADMARK1", "MODELMARK1", COVERAGE_HEADING, MODEL_HEADING, KEPT_ROUTE]) {
      expect(out.markdown, marker).toContain(marker);
    }
    expectDismissedInMarkdown(out.markdown);
    expectParity(out.markdown, out.html, [
      "LEADMARK1",
      "MODELMARK1",
      COVERAGE_HEADING,
      MODEL_HEADING,
      KEPT_ROUTE,
      DISMISSED_ROUTE,
      ...FRAMEWORKS,
    ]);
  });

  it("draws the asset graph SVG with the analyst's asset renames", () => {
    const state = caseState();
    const base = buildAssetGraph(state);
    const host = base.assets.find((a) => a.name === "HOST-B")!;
    expect(host).toBeDefined();
    const graph = applyAssetOverrides(base, { ...emptyOverrides(), renames: { [host.id]: "ASSETMARK1" } });
    const { html } = renderReportContents(state, emptyReportMeta(), undefined, graph, undefined, undefined);
    const svg = html.slice(html.indexOf("<h2>Asset–IoC Graph</h2>"));
    expect(svg).toContain("<svg");
    expect(svg).toContain("ASSETMARK1");
  });
});

describe("ReportWriter.writeAll writes the same inputs into report.html (#3898)", () => {
  let cases: CaseStore;
  let writer: ReportWriter;

  beforeEach(async () => {
    vi.stubEnv("DFIR_REPORT_SYNTH_COVERAGE", "1");
    vi.stubEnv("DFIR_REPORT_MODEL_PERF", "1");
    cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-htmlparity-")));
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    const stateStore = new StateStore(cases);
    const state = caseState();
    await stateStore.save(state);
    const synthMeta = new SynthMetaStore(cases);
    await synthMeta.record("c1", { added: [], removed: [], severityChanged: [] }, NOW, {
      durationMs: 1,
      eventCount: 3,
      iocCount: 0,
      coverage,
      synthModel: MODEL,
      findingsCount: 1,
    });
    await synthMeta.recordSecondLook("c1", {
      requests: 1,
      matched: 0,
      promoted: 0,
      leads: [LEAD],
      summary: "",
      at: NOW,
    });
    const complianceControl = new ComplianceControlStore(cases);
    await complianceControl.set("c1", { frameworks: ["GDPR"] });
    const lateralPathDismissals = new LateralPathDismissStore(cases);
    const dismissed = buildLateralPaths(state).find((p) => !withoutDismissed([p]).length)!;
    await lateralPathDismissals.add("c1", dismissed.hostIds, "backup job");
    writer = new ReportWriter(cases, stateStore, { synthMeta, complianceControl, lateralPathDismissals });
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("report.html matches report.md on the compliance filter, leads, footnotes and dismissals", async () => {
    const paths = await writer.writeAll("c1");
    const md = await readFile(paths.markdown, "utf8");
    const html = await readFile(paths.html, "utf8");
    for (const marker of ["LEADMARK1", "MODELMARK1", COVERAGE_HEADING, MODEL_HEADING, KEPT_ROUTE]) {
      expect(md, marker).toContain(marker);
    }
    expectDismissedInMarkdown(md);
    expectParity(md, html, [
      "LEADMARK1",
      "MODELMARK1",
      COVERAGE_HEADING,
      MODEL_HEADING,
      KEPT_ROUTE,
      DISMISSED_ROUTE,
      ...FRAMEWORKS,
    ]);
  });

  it("the redacted package's HTML carries the leads and the filter, but never the footnotes", async () => {
    const c = await writer.redactedReportContents("c1", (s) => s);
    expect(c.html).toContain("LEADMARK1");
    expectParity(c.markdown, c.html, ["LEADMARK1", DISMISSED_ROUTE, ...FRAMEWORKS]);
    expect(c.html).not.toContain(COVERAGE_HEADING);
    expect(c.html).not.toContain(MODEL_HEADING);
    expect(c.html).not.toContain("MODELMARK1");
  });
});
