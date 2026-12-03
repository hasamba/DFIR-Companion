// #3311: a host the case records by its IPv4 address must make only THAT address own infrastructure.
// The own-host key used to keep only the text before the first dot, so a host named `203.0.113.8`
// became `203` and every IP starting `203.` was classed "conflicted" (stale intel on our own
// machine) — in the IOC risk score, the synthesis IOC block, finding grounding and connective
// anchors. Public (documentation-range) addresses throughout: the separate internal-address rule
// would otherwise mask the regression.
import { describe, it, expect } from "vitest";
import { emptyState, type Finding, type ForensicEvent, type IOC } from "../../src/analysis/stateTypes.js";
import {
  classifyVerdict,
  iocHasBehavioralEvent,
  isKnownHostAsset,
  rankConnectiveIocs,
  shortHost,
} from "../../src/analysis/iocAnchors.js";
import { scoreIocsFromState } from "../../src/analysis/iocRiskScore.js";
import { buildSynthesisContext } from "../../src/analysis/synthSelect.js";
import { capIntelOnlyFindings } from "../../src/analysis/findingGrounding.js";

const HOST_IP = "203.0.113.8";
const OTHER_IP = "203.0.113.200";

function ev(id: string, asset: string, description = "service logon"): ForensicEvent {
  return {
    id,
    timestamp: "2026-01-01T00:00:00Z",
    description,
    severity: "Low",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset,
    sources: ["Security"],
  };
}

function suspiciousIp(id: string, value: string): IOC {
  return {
    id,
    type: "ip",
    value,
    firstSeen: "",
    enrichments: [
      { source: "OpenCTI", verdict: "suspicious", fetchedAt: "2026-01-01T00:00:00Z", status: "live" },
    ],
  };
}

function caseWithAddressHost(): ReturnType<typeof emptyState> {
  const s = emptyState("c3311");
  s.iocs.push(suspiciousIp("i8", HOST_IP), suspiciousIp("i200", OTHER_IP));
  s.forensicTimeline.push(ev("e1", HOST_IP), ev("e2", "WS-01.corp.example"));
  return s;
}

describe("own-host key keeps an address whole (#3311)", () => {
  it("keys an IPv4 address whole and a name by its first label", () => {
    expect(shortHost(HOST_IP)).toBe(HOST_IP);
    expect(shortHost(`http://${HOST_IP}:8080/x`)).toBe(HOST_IP);
    expect(shortHost("DC01.corp.example")).toBe("dc01");
    expect(shortHost("db-01:443")).toBe("db-01");
  });

  it("an address-named host matches only that exact address", () => {
    const hosts = new Set([shortHost(HOST_IP)]);
    expect(isKnownHostAsset(HOST_IP, hosts)).toBe(true);
    expect(isKnownHostAsset(OTHER_IP, hosts)).toBe(false);
    const opts = { hasBehavioralEvent: false, hostNames: hosts };
    expect(classifyVerdict(suspiciousIp("a", HOST_IP), opts)).toBe("conflicted");
    expect(classifyVerdict(suspiciousIp("b", OTHER_IP), opts)).toBe("lone-intel");
  });

  it("a named host still matches its FQDN spelling", () => {
    const hosts = new Set([shortHost("dc01.corp.example")]);
    expect(isKnownHostAsset("dc01", hosts)).toBe(true);
    expect(isKnownHostAsset("DC01.corp.example", hosts)).toBe(true);
  });
});

describe("surfaces that classify own infrastructure (#3311)", () => {
  it("IOC risk score: only the exact address is treated as own infrastructure", () => {
    const risk = scoreIocsFromState(caseWithAddressHost());
    expect(risk.i8.factors.join(" ")).toMatch(/own/i);
    expect(risk.i200.factors.join(" ")).not.toMatch(/own/i);
  });

  it("synthesis context: the exact address is an intel conflict, the other a normal verdict", () => {
    const s = caseWithAddressHost();
    const ctx = buildSynthesisContext(s, s.forensicTimeline);
    const conflictStart = ctx.indexOf("INTEL CONFLICTS");
    expect(conflictStart).toBeGreaterThanOrEqual(0);
    const conflictBlock = ctx.slice(conflictStart, ctx.indexOf("\n\n", conflictStart));
    expect(conflictBlock).toContain(HOST_IP);
    expect(conflictBlock).not.toContain(OTHER_IP);
    expect(ctx.replace(conflictBlock, "")).toContain(OTHER_IP);
  });

  it("connective anchors: internalConflict only on the exact address", () => {
    const s = caseWithAddressHost();
    // The asset graph lists only IOCs an event links, so one Low event names both addresses.
    s.forensicTimeline.push(ev("e3", "WS-01.corp.example", `connections to ${HOST_IP} and ${OTHER_IP}`));
    const anchors = rankConnectiveIocs(s);
    expect(anchors.find((a) => a.value === HOST_IP)?.internalConflict).toBe(true);
    expect(anchors.find((a) => a.value === OTHER_IP)?.internalConflict).toBe(false);
  });

  it("finding grounding: only the finding on the exact address gets the own-infrastructure note", () => {
    const s = caseWithAddressHost();
    const finding = (id: string, iocId: string): Finding => ({
      id,
      severity: "Critical",
      title: "C2 contact",
      description: "beaconing",
      confidence: 90,
      relatedIocs: [iocId],
      sourceScreenshots: [],
      mitreTechniques: [],
      firstSeen: "",
      lastUpdated: "",
      status: "open",
      corroboration: { distinctTools: 1, distinctHosts: 1, intelSources: 1, graphLinked: false },
    });
    const out = capIntelOnlyFindings({
      findings: [finding("f8", "i8"), finding("f200", "i200")],
      iocs: s.iocs,
      scopedEvents: s.forensicTimeline,
      hostNames: new Set([HOST_IP, "ws-01"].map(shortHost)),
    });
    expect(out[0].confidenceReason).toMatch(/OWN infrastructure/);
    expect(out[1].confidenceReason).not.toMatch(/OWN infrastructure/);
  });
});

describe("review follow-ups (#3311)", () => {
  it("a URL on the address-named host keeps its own-infrastructure match (fragment, trailing dot)", () => {
    const hosts = new Set([shortHost(HOST_IP)]);
    expect(isKnownHostAsset(`https://${HOST_IP}#login`, hosts)).toBe(true);
    expect(isKnownHostAsset(`https://${HOST_IP}./status`, hosts)).toBe(true);
    expect(isKnownHostAsset(`https://${OTHER_IP}#login`, hosts)).toBe(false);
  });

  it("an address does not borrow a High event about a longer neighbouring address", () => {
    const high = (description: string): ForensicEvent => ({
      ...ev("h", "WS-01", description),
      severity: "High",
    });
    expect(iocHasBehavioralEvent("203.0.113.8", [high("beacon to 203.0.113.80 over 443")])).toBe(false);
    expect(iocHasBehavioralEvent("203.0.113.8", [high("beacon to 1203.0.113.8 over 443")])).toBe(false);
    expect(iocHasBehavioralEvent("203.0.113.8", [high("beacon to 203.0.113.8.5")])).toBe(false);
    expect(iocHasBehavioralEvent("203.0.113.8", [high("beacon to 203.0.113.8:443")])).toBe(true);
    expect(iocHasBehavioralEvent("203.0.113.8", [high("beacon to 203.0.113.8.")])).toBe(true);
    expect(iocHasBehavioralEvent("203.0.113.8", [high("203.0.113.80 then 203.0.113.8")])).toBe(true);
  });

  it("with a neighbouring host, the shorter address stays lone-intel and its finding is capped", () => {
    const s = emptyState("c3311b");
    s.iocs.push(suspiciousIp("i8", "203.0.113.8"));
    s.forensicTimeline.push(ev("e1", "203.0.113.80"), {
      ...ev("e2", "WS-01", "outbound to 203.0.113.80 flagged"),
      severity: "High",
    });
    const hostNames = new Set(["203.0.113.80", "ws-01"].map(shortHost));
    const opts = { hasBehavioralEvent: iocHasBehavioralEvent("203.0.113.8", s.forensicTimeline), hostNames };
    expect(classifyVerdict(s.iocs[0], opts)).toBe("lone-intel");
    const [capped] = capIntelOnlyFindings({
      findings: [
        {
          id: "f8",
          severity: "Critical",
          title: "C2 contact",
          description: "beaconing",
          relatedIocs: ["i8"],
          sourceScreenshots: [],
          mitreTechniques: [],
          firstSeen: "",
          lastUpdated: "",
          status: "open",
          corroboration: { distinctTools: 1, distinctHosts: 1, intelSources: 1, graphLinked: false },
        },
      ],
      iocs: s.iocs,
      scopedEvents: s.forensicTimeline,
      hostNames,
    });
    expect(capped.severity).toBe("Medium");
  });
});
