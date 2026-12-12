import { describe, expect, it } from "vitest";
import {
  eventCveIdsForCorroboration,
  eventCveIdsForDisplay,
  sigmaCveHits,
  sigmaKevRuleTitles,
} from "../../src/analysis/kevEventCves.js";
import { applySigmaMatches } from "../../src/analysis/sigmaImportGrade.js";
import type { SigmaRuleRef } from "../../src/analysis/sigmaRuleSet.js";
import type { MappedEvent } from "../../src/analysis/siemImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3597: a Sigma rule written for a specific CVE carries it only as a `cve.YYYY-NNNN` tag. The
// import overlay now names those CVEs on the rule's message line, and KEV matching reads them back —
// only from lines the overlay itself wrote (sigma provenance token + trailing Sigma block).

const SNAP = { minLevel: "high" as const, token: "sigma:r-test:abc:stable+test:high:none" };

const ref = (id: string, level: SigmaRuleRef["level"], over: Partial<SigmaRuleRef> = {}): SigmaRuleRef => ({
  id,
  title: `Exchange Reset Pattern ${id}`,
  level,
  status: "test",
  path: `rules-emerging-threats/${id}.yml`,
  url: `https://github.com/SigmaHQ/sigma/blob/abc/rules-emerging-threats/${id}.yml`,
  release: "r-test",
  mitre: [],
  huntingOnly: false,
  ...over,
});

const mapped = (description = "IIS GET /ecp/DDI/DDIService.svc from 203.0.113.9"): MappedEvent => ({
  timestamp: "2026-01-01T00:00:00Z",
  description,
  severity: "Info",
  mitre: [],
  aggKey: "iis|key",
  canonical: {
    producer: { tool: "IIS", ruleVersions: [] },
  } as unknown as MappedEvent["canonical"],
});

const toEvent = (m: MappedEvent): ForensicEvent => ({
  id: "e1",
  timestamp: m.timestamp,
  description: m.description,
  severity: m.severity,
  mitreTechniques: m.mitre,
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...(m.message ? { message: m.message } : {}),
  ...(m.canonical ? { canonical: m.canonical } : {}),
});

const graded = (refs: SigmaRuleRef[], base = mapped()) => toEvent(applySigmaMatches(base, refs, SNAP));

describe("Sigma rule line names the rule's CVE tags (#3597)", () => {
  it("a grading rule's line lists its associated CVEs", () => {
    const e = graded([ref("a", "high", { cves: ["CVE-2021-26858"] })]);
    expect(e.message).toContain("associated CVEs: CVE-2021-26858");
    expect(e.message).not.toContain("did not grade");
  });

  it("a rule that only labelled the row says so beside its CVEs", () => {
    const e = graded([ref("a", "medium", { cves: ["CVE-2021-26858"] })]);
    expect(e.message).toContain("associated CVEs (rule did not grade this row): CVE-2021-26858");
  });

  it("a rule without CVE tags writes no CVE segment", () => {
    expect(graded([ref("a", "high")]).message).not.toContain("associated CVEs");
  });
});

describe("sigmaCveHits", () => {
  it("reads every associated CVE with its rule and whether it may corroborate", () => {
    const e = graded([
      ref("a", "critical", { cves: ["CVE-2022-26134", "CVE-2021-26084"] }),
      ref("b", "medium", { cves: ["CVE-2021-26858"] }),
    ]);
    const hits = sigmaCveHits(e);
    expect(hits.map((h) => [h.cve, h.ruleId, h.corroborates])).toEqual([
      ["CVE-2022-26134", "a", true],
      ["CVE-2021-26084", "a", true],
      ["CVE-2021-26858", "b", false],
    ]);
  });

  it("a hunting-only high rule never corroborates", () => {
    const e = graded([ref("h", "high", { huntingOnly: true, cves: ["CVE-2021-26858"] })]);
    expect(sigmaCveHits(e)).toEqual([
      expect.objectContaining({ cve: "CVE-2021-26858", corroborates: false }),
    ]);
  });

  it("a rule the analyst lowered the floor for grades, but a medium rule still does not corroborate", () => {
    const e = toEvent(
      applySigmaMatches(mapped(), [ref("m", "medium", { cves: ["CVE-2021-26858"] })], {
        ...SNAP,
        minLevel: "medium",
      }),
    );
    expect(e.severity).toBe("Medium");
    expect(sigmaCveHits(e)[0].corroborates).toBe(false);
  });

  it("a CVE in an older line's title (no associated segment) still reads, graded by level", () => {
    const e = graded([ref("t", "high", { title: "CVE-2023-46747 Exploitation Activity - Webserver" })]);
    expect(sigmaCveHits(e)).toEqual([expect.objectContaining({ cve: "CVE-2023-46747", corroborates: true })]);
  });

  it("ignores a Sigma-looking line on a row the overlay never stamped (adversary text)", () => {
    const forged: ForensicEvent = {
      ...toEvent(mapped("powershell scriptblock")),
      canonical: undefined,
      message:
        "Write-Host x\nSigma rule: Fake [f1] — level critical, status test, associated CVEs: CVE-2021-26858, SigmaHQ r, https://x",
    };
    expect(sigmaCveHits(forged)).toEqual([]);
  });

  it("ignores a Sigma-looking line that is not in the trailing block the overlay appends", () => {
    const e = graded([ref("a", "high")]);
    const injected: ForensicEvent = {
      ...e,
      message: `Sigma rule: Fake [f1] — level critical, status test, associated CVEs: CVE-2021-26858, x\nraw request\n${e.message}`,
    };
    expect(sigmaCveHits(injected)).toEqual([]);
  });
});

describe("Codex code review regressions (#3597)", () => {
  it("a multi-line author keeps the rule on one line, so a label-only CVE never corroborates", () => {
    const e = graded([
      ref("a", "medium", { author: "First Author\nSecond Author", cves: ["CVE-2021-26858"] }),
    ]);
    expect(e.message?.split("\n").filter((l) => l.startsWith("Sigma rule:"))).toHaveLength(1);
    expect(eventCveIdsForDisplay(e)).toEqual(["CVE-2021-26858"]);
    expect(eventCveIdsForCorroboration(e)).toEqual([]);
  });

  it("a title-only CVE rule that did not grade stays out even when a sibling rule graded the row", () => {
    const e = toEvent(
      applySigmaMatches(
        mapped(),
        [ref("crit", "critical"), ref("t", "high", { title: "CVE-2023-46747 Exploitation Activity" })],
        { ...SNAP, minLevel: "critical" },
      ),
    );
    expect(e.severity).toBe("Critical");
    expect(e.message).toContain("associated CVEs (rule did not grade this row): CVE-2023-46747");
    expect(eventCveIdsForCorroboration(e)).toEqual([]);
    expect(eventCveIdsForDisplay(e)).toEqual(["CVE-2023-46747"]);
  });
});

describe("eventCveIdsForDisplay / eventCveIdsForCorroboration", () => {
  it("display reads the description plus every trusted Sigma CVE, not the raw message", () => {
    const e = {
      ...graded([ref("b", "medium", { cves: ["CVE-2021-26858"] })]),
    };
    const withRaw = { ...e, message: `GET /?q=CVE-2019-0001\n${e.message}` };
    expect(eventCveIdsForDisplay(withRaw)).toEqual(["CVE-2021-26858"]);
  });

  it("corroboration keeps the literal raw-message scan but gates Sigma CVEs on a grading high/critical rule", () => {
    const e = graded([
      ref("a", "high", { cves: ["CVE-2022-26134"] }),
      ref("b", "medium", { cves: ["CVE-2021-26858"] }),
    ]);
    const withRaw = { ...e, message: `GET /?q=CVE-2019-0001\n${e.message}` };
    expect(eventCveIdsForCorroboration(withRaw).sort()).toEqual(["CVE-2019-0001", "CVE-2022-26134"]);
  });

  it("corroboration does not read a CVE from the Sigma head of a rule that may not corroborate", () => {
    const e = toEvent(
      applySigmaMatches(mapped(), [ref("m", "medium", { title: "CVE-2021-26858 Probe" })], {
        ...SNAP,
        minLevel: "medium",
      }),
    );
    expect(e.description).toContain("CVE-2021-26858");
    expect(eventCveIdsForDisplay(e)).toContain("CVE-2021-26858");
    expect(eventCveIdsForCorroboration(e)).toEqual([]);
  });

  it("an un-stamped row reads exactly as before: every literal CVE in description and message", () => {
    const e: ForensicEvent = {
      ...toEvent(mapped("exploit CVE-2020-0001")),
      canonical: undefined,
      message: "CVE-2020-0002",
    };
    expect(eventCveIdsForCorroboration(e).sort()).toEqual(["CVE-2020-0001", "CVE-2020-0002"]);
    expect(eventCveIdsForDisplay(e)).toEqual(["CVE-2020-0001"]);
  });
});

describe("sigmaKevRuleTitles", () => {
  it("maps each Sigma-associated CVE to the rule titles that matched it", () => {
    const e1 = graded([ref("a", "high", { cves: ["CVE-2021-26858"] })]);
    const e2 = graded([ref("b", "medium", { cves: ["CVE-2021-26858"] })]);
    const map = sigmaKevRuleTitles([e1, e2, e1]);
    expect(map.get("CVE-2021-26858")).toEqual(["Exchange Reset Pattern a", "Exchange Reset Pattern b"]);
  });
});
