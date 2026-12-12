import { describe, expect, it } from "vitest";
import { renderMarkdownReport } from "../../src/reports/markdown.js";
import { emptyReportMeta } from "../../src/reports/reportMeta.js";
import { defaultReportTemplate } from "../../src/reports/reportTemplate.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { buildKevCatalog, type KevEntry } from "../../src/analysis/kev.js";
import { createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";

// #3597: report §4.5.1 lists a KEV CVE a matched Sigma rule is associated with (its cve.* tag),
// even when no event text names the CVE, and says what that match does not prove.

const ENTRY: KevEntry = {
  cveID: "CVE-2021-26858",
  vendorProject: "Microsoft",
  product: "Exchange Server",
  vulnerabilityName: "Exchange Server Remote Code Execution",
  dateAdded: "2021-11-03",
  shortDescription: "x",
  requiredAction: "Apply updates per vendor instructions.",
  dueDate: "2021-11-17",
  knownRansomwareCampaignUse: "Known",
};

const event = (ruleVersions: string[]): ForensicEvent => ({
  id: "e1",
  timestamp: "2026-01-01T00:00:00Z",
  description: "Sigma: ProxyLogon Reset Pattern - IIS POST /ecp/DDI/DDIService.svc",
  severity: "High",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  message:
    "POST /ecp/DDI/DDIService.svc\nSigma rule: ProxyLogon Reset Pattern [r1] — level high, status test, associated CVEs: CVE-2021-26858, SigmaHQ r, https://example.invalid/r1.yml",
  canonical: createCanonicalEvent({
    event: { category: "network", type: "request" },
    time: { observed: "2026-01-01T00:00:00.000Z", normalized: "2026-01-01T00:00:00.000Z" },
    evidence: { rawRecords: [{ source: "iis", locator: "u_ex.log:1" }] },
    producer: { importer: "iis", parserVersion: "1", mappingVersion: "iis-v1", ruleVersions },
  }),
});

const render = (e: ForensicEvent) =>
  renderMarkdownReport(
    { ...emptyState("c1"), forensicTimeline: [e] },
    emptyReportMeta(),
    undefined,
    undefined,
    undefined,
    undefined,
    defaultReportTemplate(),
    buildKevCatalog([ENTRY]),
  );

describe("report KEV correlation — Sigma-associated CVEs (#3597)", () => {
  it("lists the CVE and says it is a rule association, not proof", () => {
    const md = render(event(["sigma:r:abc:test:high:none"]));
    const section = md.slice(md.indexOf("4.5.1 CISA KEV correlation"));
    expect(section).toContain("| CVE-2021-26858 |");
    expect(section).toContain('associated with Sigma rule "ProxyLogon Reset Pattern"');
    expect(section).toContain("may indicate an exploitation attempt");
  });

  it("does not trust a Sigma-looking line on a row the overlay never stamped", () => {
    const md = render(event([]));
    expect(md).not.toContain("| CVE-2021-26858 |");
  });
});
