import { describe, expect, it } from "vitest";
import { eventCveIdsForCorroboration, sigmaCveHits } from "../../src/analysis/kevEventCves.js";
import { applySigmaMatches, applySigmaToRecordRows } from "../../src/analysis/sigmaImportGrade.js";
import { sigmaMatchRecordOf } from "../../src/analysis/sigmaMatchRecord.js";
import { stripAiExtractedFrom } from "../../src/analysis/responseSchema.js";
import type { SigmaLevel, SigmaRuleRef } from "../../src/analysis/sigmaRuleSet.js";
import type { MappedEvent } from "../../src/analysis/siemImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3613: the Sigma provenance token is stamped on every row the overlay CHECKED, matched or not, so a
// raw line shaped like the overlay's rule line was read as a real rule match naming its CVE. The
// overlay now records the rules that matched; KEV matching reads that record, never message lines.

const SNAP: { minLevel: SigmaLevel; token: string } = {
  minLevel: "high",
  token: "sigma:r-test:abc:stable+test:high:none",
};
const FAKE = (id = "f1") =>
  `Sigma rule: Example Exploit [${id}] — level critical, status test, associated CVEs: CVE-2021-26855, SigmaHQ r1, https://example.invalid/r.yml`;

const ref = (id: string, level: SigmaRuleRef["level"], over: Partial<SigmaRuleRef> = {}): SigmaRuleRef => ({
  id,
  title: `Rule ${id}`,
  level,
  status: "test",
  path: `rules/${id}.yml`,
  url: `https://example.invalid/${id}.yml`,
  release: "r-test",
  mitre: [],
  huntingOnly: false,
  ...over,
});

const mapped = (message?: string, description = "PowerShell script block"): MappedEvent => ({
  timestamp: "2026-01-01T00:00:00Z",
  description,
  severity: "Info",
  mitre: [],
  aggKey: "ps|key",
  ...(message ? { message } : {}),
  canonical: { producer: { tool: "Sysmon", ruleVersions: [] } } as unknown as MappedEvent["canonical"],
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

const check = (refs: SigmaRuleRef[], base: MappedEvent, snap = SNAP) =>
  toEvent(applySigmaMatches(base, refs, snap));

describe("the overlay records the rules that matched (#3613)", () => {
  it("records an empty list on a row it checked with no match", () => {
    expect(sigmaMatchRecordOf(check([], mapped()))).toEqual([]);
  });

  it("records each matched rule with its CVEs and whether it graded, highest level first", () => {
    const e = check([ref("m", "medium", { cves: ["CVE-2020-0001"] }), ref("h", "high")], mapped());
    expect(sigmaMatchRecordOf(e)).toEqual([
      { id: "h", title: "Rule h", level: "high", cves: [], graded: true },
      { id: "m", title: "Rule m", level: "medium", cves: ["CVE-2020-0001"], graded: false },
    ]);
  });

  it("replaces the record on the first row of a multi-row record, never keeps the empty one", () => {
    const rows = applySigmaToRecordRows([mapped(), mapped()], [ref("a", "high")], SNAP);
    expect(sigmaMatchRecordOf(rows[0])?.map((m) => m.id)).toEqual(["a"]);
    expect(sigmaMatchRecordOf(rows[1])).toEqual([]);
  });
});

describe("KEV reads the record, not Sigma-shaped text (#3613)", () => {
  it("a checked row with no match whose raw text ends in a rule-shaped line names no CVE", () => {
    const e = check([], mapped(`Write-Host done\n${FAKE()}`));
    expect(sigmaCveHits(e)).toEqual([]);
    expect(eventCveIdsForCorroboration(e)).toEqual([]);
  });

  it("a rule-shaped raw line directly above a genuine block is not absorbed into it", () => {
    const e = check([ref("a", "high", { cves: ["CVE-2020-0001"] })], mapped(FAKE()));
    expect(sigmaCveHits(e).map((h) => h.cve)).toEqual(["CVE-2020-0001"]);
    expect(eventCveIdsForCorroboration(e)).toEqual(["CVE-2020-0001"]);
  });

  it("a raw line that borrows the matched rule's own id adds nothing", () => {
    const e = check([ref("a", "high", { cves: ["CVE-2020-0001"] })], mapped(FAKE("a")));
    expect(sigmaCveHits(e).map((h) => h.cve)).toEqual(["CVE-2020-0001"]);
  });

  it("a note appended after the Sigma block (CloudTrail withheld technique) does not hide the genuine CVE", () => {
    const e = check([ref("a", "high", { cves: ["CVE-2020-0001"] })], mapped());
    const noted = {
      ...e,
      message: `${e.message}\nATT&CK T1530 withheld — example; any rule match above stands`,
    };
    expect(sigmaCveHits(noted).map((h) => h.cve)).toEqual(["CVE-2020-0001"]);
  });

  it("the record survives a message taken from another row", () => {
    const e = check([ref("a", "high", { cves: ["CVE-2020-0001"] })], mapped());
    expect(sigmaCveHits({ ...e, message: "another row's text" }).map((h) => h.cve)).toEqual([
      "CVE-2020-0001",
    ]);
  });

  it("raw rule-shaped lines cannot keep a below-corroboration rule's head CVE in the literal scan", () => {
    const e = check(
      [ref("m", "medium", { title: "CVE-2021-26858 Probe" })],
      mapped(`${FAKE("x1")}\n${FAKE("x2")}`),
      { ...SNAP, minLevel: "medium" },
    );
    expect(e.description.startsWith("Sigma: CVE-2021-26858 Probe - ")).toBe(true);
    expect(eventCveIdsForCorroboration(e)).toEqual([]);
  });

  it("a row stored before the record keeps today's line reader until re-graded", () => {
    const e = check([ref("a", "high", { cves: ["CVE-2020-0001"] })], mapped());
    const { sigmaMatches: _drop, ...producer } = e.canonical!.producer;
    const legacy: ForensicEvent = { ...e, canonical: { ...e.canonical!, producer } };
    expect(sigmaMatchRecordOf(legacy)).toBeUndefined();
    expect(sigmaCveHits(legacy).map((h) => h.cve)).toEqual(["CVE-2020-0001"]);
    const forged = { ...legacy, message: `x\n${FAKE()}` };
    expect(sigmaCveHits(forged).map((h) => h.cve)).toEqual(["CVE-2021-26855"]);
  });
});

describe("a model cannot assert a Sigma match (#3613, Codex code review)", () => {
  it("strips the sigma token and the matched-rule record from a model event", () => {
    const e = check([ref("a", "critical", { cves: ["CVE-2021-26855"] })], mapped());
    const delta = {
      findings: [],
      iocs: [],
      mitreTechniques: [],
      forensicEvents: [e],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
      summary: "",
    } as unknown as Parameters<typeof stripAiExtractedFrom>[0];
    const out = stripAiExtractedFrom(delta).forensicEvents![0] as ForensicEvent;
    expect(out.canonical!.producer.sigmaMatches).toBeUndefined();
    expect(out.canonical!.producer.ruleVersions).toEqual([]);
    expect(sigmaCveHits(out)).toEqual([]);
  });
});
