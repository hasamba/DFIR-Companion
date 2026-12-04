import { describe, it, expect } from "vitest";
import { classifyVerdict, iocHasBehavioralEvent, isInternalAddress } from "../../src/analysis/iocAnchors.js";
import { capIntelOnlyFindings } from "../../src/analysis/findingGrounding.js";
import { severityCapOf } from "../../src/analysis/findingSeverityRestore.js";
import type { Finding, ForensicEvent, IOC, IocEnrichment } from "../../src/analysis/stateTypes.js";

const hostNames = new Set(["db-01"]);

function ioc(p: Partial<IOC>): IOC {
  return {
    id: p.id ?? "i1",
    type: p.type ?? "domain",
    value: p.value ?? "evil.example",
    firstSeen: "",
    ...p,
  };
}
function enr(p: Partial<IocEnrichment>): IocEnrichment {
  return {
    source: p.provider ?? "VirusTotal",
    verdict: "malicious",
    fetchedAt: "2026-01-01T00:00:00Z",
    status: "live", // a tracked, live assertion (#1024) — the gate reads actionable ones only
    ...p,
  };
}
function ev(p: Partial<ForensicEvent>): ForensicEvent {
  return {
    id: p.id ?? "e1",
    timestamp: "2026-01-01T00:00:00Z",
    description: p.description ?? "x",
    severity: p.severity ?? "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...p,
  };
}
function f(p: Partial<Finding>): Finding {
  return {
    id: p.id ?? "f1",
    severity: p.severity ?? "Critical",
    title: p.title ?? "C2 via malicious domain",
    description: "",
    relatedIocs: p.relatedIocs ?? [],
    sourceScreenshots: [],
    mitreTechniques: [],
    firstSeen: "",
    lastUpdated: "",
    status: "open",
    ...p,
  };
}

describe("isInternalAddress", () => {
  it("recognizes RFC1918 / loopback / CGNAT", () => {
    expect(isInternalAddress("10.1.2.3")).toBe(true);
    expect(isInternalAddress("192.168.0.5")).toBe(true);
    expect(isInternalAddress("172.16.9.9")).toBe(true);
    expect(isInternalAddress("127.0.0.1")).toBe(true);
    expect(isInternalAddress("100.64.0.1")).toBe(true);
    expect(isInternalAddress("8.8.8.8")).toBe(false);
    expect(isInternalAddress("172.32.0.1")).toBe(false);
  });
  // #3324: the hint knew only IPv4, so an internal IPv6 or IPv4-mapped peer was never "internal".
  it("recognizes IPv6 loopback, link-local, unique-local and IPv4-mapped internal addresses", () => {
    expect(isInternalAddress("::1")).toBe(true);
    expect(isInternalAddress("fe80::1")).toBe(true);
    expect(isInternalAddress("fe80::1%eth0")).toBe(true);
    expect(isInternalAddress("fd12:3456:789a::10")).toBe(true);
    expect(isInternalAddress("::ffff:10.1.2.3")).toBe(true);
    expect(isInternalAddress("::ffff:7f00:1")).toBe(true);
    expect(isInternalAddress("[fe80::1]:443")).toBe(true);
    expect(isInternalAddress("2001:db8::99")).toBe(false);
    expect(isInternalAddress("::ffff:8.8.8.8")).toBe(false);
  });
  it("reads the host of a URL or host:port, and never a domain that merely starts with digits", () => {
    expect(isInternalAddress("10.1.2.3:443")).toBe(true);
    expect(isInternalAddress("http://10.1.2.3/")).toBe(true);
    expect(isInternalAddress("10.example.com")).toBe(false);
  });
});

describe("classifyVerdict", () => {
  const vt = enr({ source: "VirusTotal", verdict: "malicious" });
  it("flags a verdict on the case's own host asset as conflicted", () => {
    const c = classifyVerdict(
      ioc({ value: "db-01.corp.local", enrichments: [enr({ source: "OpenCTI", verdict: "suspicious" })] }),
      { hasBehavioralEvent: false, hostNames },
    );
    expect(c).toBe("conflicted");
  });
  it("flags a verdict on an internal IP as conflicted", () => {
    expect(
      classifyVerdict(ioc({ value: "10.0.0.5", enrichments: [enr({ source: "X", verdict: "malicious" })] }), {
        hasBehavioralEvent: true,
        hostNames,
      }),
    ).toBe("conflicted");
  });
  it("flags a verdict on an internal IPv6 or IPv4-mapped address as conflicted, like its IPv4 twin (#3324)", () => {
    const verdictOn = (value: string) =>
      classifyVerdict(ioc({ value, enrichments: [enr({ source: "X", verdict: "malicious" })] }), {
        hasBehavioralEvent: false,
        hostNames: new Set<string>(),
      });
    for (const value of [
      "fd12:3456:789a::10",
      "fe80::1",
      "fe80::1%eth0",
      "::1",
      "::ffff:10.1.2.3",
      "::ffff:7f00:1",
    ]) {
      expect(verdictOn(value), value).toBe("conflicted");
    }
    expect(verdictOn("::ffff:10.1.2.3")).toBe(verdictOn("10.1.2.3"));
    expect(verdictOn("2001:db8::99")).toBe("lone-intel");
  });
  // #933 item 18: origins, not providers. Two named origins are "multi-origin" (independence not
  // established); two adapters with no recorded lineage are "lone-intel"; MISP relaying an abuse.ch
  // feed beside ThreatFox is ONE origin. Only a Medium+ event in this case earns "corroborated".
  it("is multi-origin — never corroborated — with two named origins and no local event", () => {
    expect(
      classifyVerdict(
        ioc({
          enrichments: [
            enr({
              source: "VirusTotal",
              verdict: "malicious",
              originKind: "aggregate",
              origins: ["VirusTotal"],
            }),
            enr({
              source: "ThreatFox",
              provider: "Hunting.ch",
              verdict: "suspicious",
              originKind: "first-party",
              origins: ["abuse.ch"],
            }),
          ],
        }),
        { hasBehavioralEvent: false, hostNames },
      ),
    ).toBe("multi-origin");
  });
  it("is lone-intel with two adapters that record no lineage (A + B)", () => {
    expect(
      classifyVerdict(
        ioc({
          enrichments: [
            enr({ provider: "A", verdict: "malicious" }),
            enr({ provider: "B", verdict: "suspicious" }),
          ],
        }),
        { hasBehavioralEvent: false, hostNames },
      ),
    ).toBe("lone-intel");
  });
  it("is lone-intel when two feeds relay one report (MISP by abuse.ch + ThreatFox)", () => {
    expect(
      classifyVerdict(
        ioc({
          enrichments: [
            enr({ source: "MISP", verdict: "malicious", originKind: "relay", origins: ["abuse.ch"] }),
            enr({
              source: "ThreatFox",
              provider: "Hunting.ch",
              verdict: "malicious",
              originKind: "first-party",
              origins: ["abuse.ch"],
            }),
          ],
        }),
        { hasBehavioralEvent: false, hostNames },
      ),
    ).toBe("lone-intel");
  });
  it("is lone-intel with a legacy MISP record (lineage not recorded) beside VirusTotal", () => {
    expect(
      classifyVerdict(ioc({ enrichments: [vt, enr({ source: "MISP", verdict: "malicious" })] }), {
        hasBehavioralEvent: false,
        hostNames,
      }),
    ).toBe("lone-intel");
  });
  it("is corroborated by a local event even when the hit's lineage is not recorded", () => {
    expect(
      classifyVerdict(ioc({ enrichments: [enr({ source: "MISP", verdict: "malicious" })] }), {
        hasBehavioralEvent: true,
        hostNames,
      }),
    ).toBe("corroborated");
  });
  it("is corroborated with one provider PLUS a behavioral event", () => {
    expect(classifyVerdict(ioc({ enrichments: [vt] }), { hasBehavioralEvent: true, hostNames })).toBe(
      "corroborated",
    );
  });
  it("is lone-intel with one provider and no behavioral event", () => {
    expect(classifyVerdict(ioc({ enrichments: [vt] }), { hasBehavioralEvent: false, hostNames })).toBe(
      "lone-intel",
    );
  });
  it("is none with no malicious/suspicious verdict", () => {
    expect(
      classifyVerdict(ioc({ enrichments: [enr({ source: "X", verdict: "harmless" })] }), {
        hasBehavioralEvent: false,
        hostNames,
      }),
    ).toBe("none");
  });
});

describe("iocHasBehavioralEvent", () => {
  it("matches a value in a High-severity event's structured field or description", () => {
    expect(
      iocHasBehavioralEvent("evil.exe", [ev({ severity: "Critical", description: "ran evil.exe" })]),
    ).toBe(true);
    expect(iocHasBehavioralEvent("1.2.3.4", [ev({ severity: "Medium", dstIp: "1.2.3.4" })])).toBe(true);
  });
  it("ignores Low/Info events (not behavioral corroboration)", () => {
    expect(iocHasBehavioralEvent("1.2.3.4", [ev({ severity: "Info", dstIp: "1.2.3.4" })])).toBe(false);
  });
});

describe("capIntelOnlyFindings — northpeak class", () => {
  it("floors a Critical finding driven only by a conflicted (own-server) verdict", () => {
    const events = [
      ev({
        id: "e1",
        severity: "Info",
        description: "connection to db-01.corp.local",
        asset: "db-01.corp.local",
        dstIp: "db-01.corp.local",
      }),
    ];
    const finding = f({
      id: "f1",
      severity: "Critical",
      confidence: 92,
      relatedIocs: ["i1"],
      corroboration: { distinctTools: 1, distinctHosts: 1, intelSources: 1, graphLinked: false },
    });
    const out = capIntelOnlyFindings({
      findings: [finding],
      iocs: [
        ioc({
          id: "i1",
          value: "db-01.corp.local",
          enrichments: [enr({ source: "OpenCTI", verdict: "suspicious" })],
        }),
      ],
      scopedEvents: events,
      hostNames,
    });
    expect(out[0].severity).toBe("Medium");
    expect(out[0].confidence).toBe(60);
    expect(out[0].confidenceReason).toMatch(/OWN infrastructure/i);
  });

  it("does NOT floor a finding with behavioral corroboration (2 tools)", () => {
    const finding = f({
      id: "f1",
      severity: "Critical",
      confidence: 95,
      relatedIocs: ["i1"],
      corroboration: { distinctTools: 2, distinctHosts: 1, intelSources: 1, graphLinked: false },
    });
    const out = capIntelOnlyFindings({
      findings: [finding],
      iocs: [
        ioc({ id: "i1", value: "evil.example", enrichments: [enr({ source: "VT", verdict: "malicious" })] }),
      ],
      scopedEvents: [],
      hostNames,
    });
    expect(out[0].severity).toBe("Critical");
    expect(out[0].confidence).toBe(95);
  });

  it("does NOT floor a finding not driven by intel at all", () => {
    const finding = f({
      id: "f1",
      severity: "High",
      confidence: 88,
      relatedIocs: ["i1"],
      corroboration: { distinctTools: 1, distinctHosts: 1, intelSources: 0, graphLinked: false },
    });
    const out = capIntelOnlyFindings({
      findings: [finding],
      iocs: [ioc({ id: "i1", value: "plain.example", enrichments: [] })],
      scopedEvents: [],
      hostNames,
    });
    expect(out[0].severity).toBe("High");
  });

  it("floors a lone-intel-only High finding to Medium/60", () => {
    const finding = f({
      id: "f1",
      severity: "High",
      confidence: 80,
      relatedIocs: ["i1"],
      corroboration: { distinctTools: 1, distinctHosts: 1, intelSources: 1, graphLinked: false },
    });
    const out = capIntelOnlyFindings({
      findings: [finding],
      iocs: [
        ioc({ id: "i1", value: "lone.example", enrichments: [enr({ source: "VT", verdict: "malicious" })] }),
      ],
      scopedEvents: [],
      hostNames,
    });
    expect(out[0].severity).toBe("Medium");
    expect(out[0].confidence).toBe(60);
    expect(out[0].confidenceReason).toMatch(/single-provider threat-intel/i);
    expect(severityCapOf(out[0])).toEqual({ from: "High", to: "Medium", gates: ["intel-only"] });
  });

  it("floors a multi-origin-only High finding too — two names are not activity (#933 item 18)", () => {
    const finding = f({
      id: "f1",
      severity: "High",
      confidence: 85,
      relatedIocs: ["i1"],
      corroboration: { distinctTools: 1, distinctHosts: 1, intelSources: 1, graphLinked: false },
    });
    const out = capIntelOnlyFindings({
      findings: [finding],
      iocs: [
        ioc({
          id: "i1",
          value: "two-names.example",
          enrichments: [
            enr({
              source: "VirusTotal",
              verdict: "malicious",
              originKind: "aggregate",
              origins: ["VirusTotal"],
            }),
            enr({
              source: "URLhaus",
              provider: "Hunting.ch",
              verdict: "malicious",
              originKind: "first-party",
              origins: ["abuse.ch"],
            }),
          ],
        }),
      ],
      scopedEvents: [],
      hostNames,
    });
    expect(out[0].severity).toBe("Medium");
    expect(out[0].confidence).toBe(60);
    expect(out[0].confidenceReason).toMatch(/2\+ named origins, independence not established/);
  });
});
