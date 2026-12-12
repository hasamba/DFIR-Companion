import { describe, expect, it } from "vitest";
import { renderMarkdownReport } from "../../src/reports/markdown.js";
import { emptyReportMeta } from "../../src/reports/reportMeta.js";
import { defaultReportTemplate } from "../../src/reports/reportTemplate.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { buildKevCatalog } from "../../src/analysis/kev.js";
import { createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";

// #3598: report §4.5.1 lists KEV entry-point candidates even when no CVE is named in the evidence,
// under a caveat that they are inferred from the product and unverified.

const CATALOG = buildKevCatalog([
  {
    cveID: "CVE-2021-26855",
    vendorProject: "Microsoft",
    product: "Exchange Server",
    vulnerabilityName: "Exchange Server RCE",
    dateAdded: "2021-11-03",
    shortDescription: "x",
    requiredAction: "Apply updates.",
    dueDate: "2021-11-17",
    knownRansomwareCampaignUse: "Known",
  },
]);

const event = (over: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id: "e1",
  timestamp: "2023-05-02T10:00:00Z",
  description:
    'Suspicious child: Image=C:\\Windows\\System32\\cmd.exe - ParentImage=C:\\Windows\\System32\\inetsrv\\w3wp.exe - ParentCommandLine=… -ap "MSExchangeOWAAppPool" @ HOST-A',
  severity: "High",
  mitreTechniques: ["T1190"],
  relatedFindingIds: [],
  sourceScreenshots: [],
  asset: "HOST-A",
  canonical: createCanonicalEvent({
    event: { category: "process", type: "start" },
    time: { observed: "2023-05-02T10:00:00.000Z", normalized: "2023-05-02T10:00:00.000Z" },
    evidence: { rawRecords: [{ source: "sysmon", locator: "evtx:1" }] },
    producer: { importer: "evtx", parserVersion: "1", mappingVersion: "v1" },
    process: {
      name: "cmd.exe",
      parent: { name: "w3wp.exe", commandLine: 'w3wp.exe -ap "MSExchangeOWAAppPool"' },
    },
  }),
  ...over,
});

const render = (events: ForensicEvent[]) => {
  const md = renderMarkdownReport(
    { ...emptyState("c1"), forensicTimeline: events },
    emptyReportMeta(),
    undefined,
    undefined,
    undefined,
    undefined,
    defaultReportTemplate(),
    CATALOG,
  );
  return md.slice(md.indexOf("4.5.1 CISA KEV correlation"));
};

describe("report KEV entry-point candidates (#3598)", () => {
  it("renders candidates when no CVE in the case matches KEV", () => {
    const section = render([event()]);
    expect(section).toContain("No CVEs found in this case match");
    expect(section).toContain("#### Candidate entry-point CVEs to verify");
    expect(section).toContain("not a CVE named in the evidence");
    expect(section).toMatch(/\| HOST-A \| Microsoft Exchange Server \|.*CVE-2021-26855 \(ransomware\)/);
    expect(section).toContain("build number and installed updates on HOST-A as of 2023-05-02");
  });

  it("does not list the candidate as a KEV match", () => {
    const section = render([event()]);
    expect(section).not.toContain("| CVE-2021-26855 | Microsoft Exchange Server |");
    expect(section).not.toContain("CVE(s) in this case match the CISA KEV catalog");
  });

  it("renders nothing extra without exploitation-shaped evidence", () => {
    expect(render([event({ mitreTechniques: ["T1059"] })])).not.toContain("Candidate entry-point");
  });
});
