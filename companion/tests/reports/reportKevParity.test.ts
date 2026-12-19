import { describe, expect, it } from "vitest";
import JSZip from "jszip";
import { renderMarkdownReport } from "../../src/reports/markdown.js";
import { renderHtmlReport } from "../../src/reports/html.js";
import { renderDocxReportChecked } from "../../src/reports/docx.js";
import { renderReportContents } from "../../src/reports/reportContents.js";
import { emptyReportMeta } from "../../src/reports/reportMeta.js";
import { defaultReportTemplate } from "../../src/reports/reportTemplate.js";
import { buildAssetGraph } from "../../src/analysis/assetGraph.js";
import { emptyState, type ForensicEvent, type InvestigationState } from "../../src/analysis/stateTypes.js";
import { buildKevCatalog, type KevEntry } from "../../src/analysis/kev.js";

// #3878: report.html and the .docx left out §4.5.1 CISA KEV correlation that report.md carries —
// the KEV catalog was passed to the Markdown render only. Every format must carry the same section.

const ENTRY: KevEntry = {
  cveID: "CVE-2018-13379",
  vendorProject: "Fortinet",
  product: "FortiOS",
  vulnerabilityName: "FortiOS SSL VPN Path Traversal",
  dateAdded: "2021-11-03",
  shortDescription: "x",
  requiredAction: "Apply updates per vendor instructions.",
  dueDate: "2021-11-17",
  knownRansomwareCampaignUse: "Known",
};

const EVENT: ForensicEvent = {
  id: "e1",
  timestamp: "2026-01-01T00:00:00Z",
  description: "Exploitation attempt of CVE-2018-13379 against the SSL VPN portal",
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
};

const state = (): InvestigationState => ({ ...emptyState("c1"), forensicTimeline: [EVENT] });
const catalog = () => buildKevCatalog([ENTRY]);
const SECTION = "CISA KEV correlation";
const STATEMENT = "match the CISA KEV catalog";

const html = (kev?: ReturnType<typeof catalog>) =>
  renderHtmlReport(
    state(),
    emptyReportMeta(),
    undefined,
    undefined,
    undefined,
    undefined,
    defaultReportTemplate(),
    undefined,
    undefined,
    undefined,
    undefined,
    undefined,
    kev,
  );

const docxText = async (kev?: ReturnType<typeof catalog>): Promise<string> => {
  const { buffer } = await renderDocxReportChecked(
    state(),
    emptyReportMeta(),
    undefined,
    defaultReportTemplate(),
    null,
    undefined,
    undefined,
    kev,
  );
  const xml = await (await JSZip.loadAsync(buffer)).file("word/document.xml")!.async("string");
  return xml.replace(/<[^>]+>/g, "");
};

describe("CISA KEV correlation in every report format (#3878)", () => {
  it("report.md carries the section (baseline)", () => {
    const md = renderMarkdownReport(
      state(),
      emptyReportMeta(),
      undefined,
      undefined,
      undefined,
      undefined,
      defaultReportTemplate(),
      catalog(),
    );
    expect(md).toContain(SECTION);
    expect(md).toContain(STATEMENT);
  });

  it("report.html carries the section when a catalog is given", () => {
    const out = html(catalog());
    expect(out).toContain(SECTION);
    expect(out).toContain(STATEMENT);
    expect(out).toContain("CVE-2018-13379");
  });

  it("renderReportContents threads the catalog into the HTML", () => {
    const st = state();
    const contents = renderReportContents(
      st,
      emptyReportMeta(),
      undefined,
      buildAssetGraph(st),
      undefined,
      undefined,
      defaultReportTemplate(),
      catalog(),
    );
    expect(contents.markdown).toContain(SECTION);
    expect(contents.html).toContain(SECTION);
    expect(contents.html).toContain(STATEMENT);
  });

  it("the .docx carries the section when a catalog is given", async () => {
    const text = await docxText(catalog());
    expect(text).toContain(SECTION);
    expect(text).toContain(STATEMENT);
  });

  it("no catalog → no format carries the section", async () => {
    expect(html()).not.toContain(SECTION);
    expect(await docxText()).not.toContain(SECTION);
  });
});
