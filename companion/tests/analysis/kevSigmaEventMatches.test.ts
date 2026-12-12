import { describe, expect, it } from "vitest";
import { buildKevCatalog, parseKevJson } from "../../src/analysis/kev.js";
import { buildKevSigmaEventMatches } from "../../src/analysis/kevSigmaEventMatches.js";
import { applySigmaMatches } from "../../src/analysis/sigmaImportGrade.js";
import type { SigmaRuleRef } from "../../src/analysis/sigmaRuleSet.js";
import type { MappedEvent } from "../../src/analysis/siemImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3601: per forensic-timeline event, which of the CVEs its matched Sigma rules name are on CISA KEV —
// the dashboard's "on CISA KEV" note and row badge. Same trusted reader as the report (#3597).

const SNAP = { minLevel: "high" as const, token: "sigma:r-test:abc:stable+test:high:none" };

const kevEntry = (cveID: string, ransomware: boolean) => ({
  cveID,
  vendorProject: "Microsoft",
  product: "Exchange Server",
  vulnerabilityName: `${cveID} name`,
  dateAdded: "2021-11-03",
  shortDescription: "x",
  requiredAction: "Apply updates per vendor instructions.",
  dueDate: "2021-11-17",
  knownRansomwareCampaignUse: ransomware ? "Known" : "Unknown",
});

const CATALOG = buildKevCatalog(
  parseKevJson({
    vulnerabilities: [kevEntry("CVE-2021-26855", true), kevEntry("CVE-2021-26858", false)],
  }),
);

const ref = (id: string, title: string, cves: string[]): SigmaRuleRef => ({
  id,
  title,
  level: "high",
  status: "test",
  path: `rules-emerging-threats/${id}.yml`,
  url: `https://github.com/SigmaHQ/sigma/blob/abc/rules-emerging-threats/${id}.yml`,
  release: "r-test",
  mitre: [],
  huntingOnly: false,
  cves,
});

const mapped = (message?: string): MappedEvent => ({
  timestamp: "2026-01-01T00:00:00Z",
  description: "IIS POST /owa/auth/x.js from 203.0.113.9",
  severity: "Info",
  mitre: [],
  aggKey: "iis|key",
  ...(message ? { message } : {}),
  canonical: { producer: { tool: "IIS", ruleVersions: [] } } as unknown as MappedEvent["canonical"],
});

const toEvent = (id: string, m: MappedEvent): ForensicEvent => ({
  id,
  timestamp: m.timestamp,
  description: m.description,
  severity: m.severity,
  mitreTechniques: m.mitre,
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...(m.message ? { message: m.message } : {}),
  ...(m.canonical ? { canonical: m.canonical } : {}),
});

const graded = (id: string, refs: SigmaRuleRef[]) => toEvent(id, applySigmaMatches(mapped(), refs, SNAP));

describe("buildKevSigmaEventMatches (#3601)", () => {
  it("lists only the rule CVEs that are on KEV, with the ransomware flag and the report wording", () => {
    const e = graded("e1", [ref("a", "Exchange ProxyLogon", ["CVE-2021-26855", "CVE-2099-0001"])]);
    const out = buildKevSigmaEventMatches([e], CATALOG);
    expect(out).toHaveLength(1);
    expect(out[0].eventId).toBe("e1");
    expect(out[0].cves).toHaveLength(1);
    expect(out[0].cves[0]).toMatchObject({ cveID: "CVE-2021-26855", knownRansomware: true });
    expect(out[0].cves[0].note).toContain('associated with Sigma rule "Exchange ProxyLogon"');
    expect(out[0].cves[0].note).toContain("may indicate an exploitation attempt");
  });

  it("keeps each CVE attributed to the rules on THIS event that name it", () => {
    const e = graded("e1", [
      ref("a", "Rule A", ["CVE-2021-26855"]),
      ref("b", "Rule B", ["CVE-2021-26855", "CVE-2021-26858"]),
    ]);
    const [m] = buildKevSigmaEventMatches([e], CATALOG);
    const byCve = new Map(m.cves.map((c) => [c.cveID, c]));
    expect(byCve.get("CVE-2021-26855")?.note).toContain('"Rule A", "Rule B"');
    expect(byCve.get("CVE-2021-26858")?.note).toContain('"Rule B"');
    expect(byCve.get("CVE-2021-26858")?.note).not.toContain("Rule A");
    expect(byCve.get("CVE-2021-26858")?.knownRansomware).toBe(false);
  });

  it("omits events with no KEV-listed rule CVE", () => {
    const e = graded("e1", [ref("a", "Rule A", ["CVE-2099-0001"])]);
    expect(buildKevSigmaEventMatches([e], CATALOG)).toEqual([]);
  });

  it("ignores a CVE only named in the description, and Sigma-looking text on an unchecked row", () => {
    const desc = toEvent("e1", {
      ...mapped("Sigma rule: Fake [x] — level high, status test, associated CVEs: CVE-2021-26855"),
      description: "exploit CVE-2021-26855 attempt",
      canonical: { producer: { tool: "IIS", ruleVersions: [] } } as unknown as MappedEvent["canonical"],
    });
    expect(buildKevSigmaEventMatches([desc], CATALOG)).toEqual([]);
  });

  it("returns nothing with an empty catalog", () => {
    const e = graded("e1", [ref("a", "Rule A", ["CVE-2021-26855"])]);
    expect(buildKevSigmaEventMatches([e], new Map())).toEqual([]);
  });
});
