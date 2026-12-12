import { describe, it, expect } from "vitest";
import {
  groundAndScoreFindings,
  corroborationLabel,
  UNGROUNDED_CONFIDENCE_CAP,
  SINGLE_SOURCE_CONFIDENCE_CAP,
  HUNT_ARTIFACT_CONFIDENCE_CAP,
  CONTENT_MISMATCH_CONFIDENCE_CAP,
  CONTENT_MISMATCH_SEVERITY_FLOOR,
  LATERAL_UNCONFIRMED_CONFIDENCE_CAP,
  LATERAL_UNCONFIRMED_SEVERITY_FLOOR,
  DECOY_BINARY_CONFIDENCE_CAP,
  DECOY_BINARY_SEVERITY_FLOOR,
  BUILD_BASELINE_CONFIDENCE_CAP,
  BUILD_BASELINE_SEVERITY_FLOOR,
  ECHO_ONLY_SEVERITY_CAP,
} from "../../src/analysis/findingGrounding.js";
import type { Finding, ForensicEvent, IOC } from "../../src/analysis/stateTypes.js";
import { capLabSetupRow, labSetupPaths } from "../../src/analysis/labSetupTransfer.js";
import { severityCapOf } from "../../src/analysis/findingSeverityRestore.js";

// #1973: every gate that lowers a severity records what it lowered and why.
const cap = severityCapOf;

function f(p: Partial<Finding>): Finding {
  return {
    id: p.id ?? "f1",
    severity: p.severity ?? "High",
    title: p.title ?? "A finding",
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
function ev(p: Partial<ForensicEvent>): ForensicEvent {
  return {
    id: p.id ?? "e1",
    timestamp: "2026-01-01T00:00:00Z",
    description: "x",
    severity: p.severity ?? "High",
    mitreTechniques: [],
    relatedFindingIds: p.relatedFindingIds ?? [],
    sourceScreenshots: [],
    ...p,
  };
}
function ioc(p: Partial<IOC>): IOC {
  return { id: p.id ?? "i1", type: p.type ?? "ip", value: p.value ?? "1.2.3.4", firstSeen: "", ...p };
}

describe("groundAndScoreFindings", () => {
  it("flags a finding with no cited in-scope evidence as ungrounded and caps confidence", () => {
    const out = groundAndScoreFindings({
      findings: [f({ id: "f1", confidence: 95, relatedEventIds: ["missing"] })],
      scopedEvents: [ev({ id: "e1" })],
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
    expect(out[0].ungrounded).toBe(true);
    expect(out[0].confidence).toBe(UNGROUNDED_CONFIDENCE_CAP);
    expect(out[0].confidenceReason).toMatch(/no cited evidence/i);
    expect(out[0].relatedEventIds).toEqual([]);
  });

  it("grounds a deterministic backfill finding via the REVERSE link (event.relatedFindingIds)", () => {
    // backfillHighSeverityFindings sets no forward relatedEventIds — only the event points back.
    const out = groundAndScoreFindings({
      findings: [f({ id: "f-auto-e1", confidence: 100, relatedEventIds: [] })],
      scopedEvents: [
        ev({ id: "e1", relatedFindingIds: ["f-auto-e1"], sources: ["Velociraptor", "THOR"], asset: "H1" }),
      ],
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
    expect(out[0].ungrounded).toBeUndefined();
    expect(out[0].relatedEventIds).toEqual(["e1"]);
    expect(out[0].corroboration).toEqual({
      distinctTools: 2,
      independentTools: 2, // #3203: two tools on a row with no record lineage stay independent
      distinctHosts: 1,
      intelSources: 0,
      graphLinked: false,
      verdictFirst: true,
      huntArtifactOnly: false,
      kevLinked: false,
    });
    expect(out[0].confidence).toBe(100); // corroborated by 2 tools → not capped
  });

  it("caps a grounded but single-tool/single-host/uncorroborated finding at 65", () => {
    const out = groundAndScoreFindings({
      findings: [f({ id: "f1", confidence: 90, relatedEventIds: ["e1"] })],
      scopedEvents: [ev({ id: "e1", sources: ["OneTool"], asset: "H1" })],
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
    expect(out[0].confidence).toBe(SINGLE_SOURCE_CONFIDENCE_CAP);
    expect(out[0].confidenceReason).toMatch(/single-source/i);
  });

  it("does not cap a single-tool finding that IS graph-linked", () => {
    const out = groundAndScoreFindings({
      findings: [f({ id: "f1", confidence: 90, relatedEventIds: ["e1"] })],
      scopedEvents: [ev({ id: "e1", sources: ["OneTool"], asset: "H1" })],
      iocs: [],
      graphLinkedEventIds: new Set(["e1"]),
    });
    expect(out[0].confidence).toBe(90);
    expect(out[0].corroboration?.graphLinked).toBe(true);
  });

  it("counts intel-flagged related IOCs and does not cap when intel backs a single-tool finding", () => {
    const out = groundAndScoreFindings({
      findings: [f({ id: "f1", confidence: 88, relatedEventIds: ["e1"], relatedIocs: ["i1"] })],
      scopedEvents: [ev({ id: "e1", sources: ["OneTool"], asset: "H1" })],
      iocs: [
        ioc({
          id: "i1",
          enrichments: [{ source: "VirusTotal", verdict: "malicious", fetchedAt: "", status: "live" }],
        }),
      ],
      graphLinkedEventIds: new Set(),
    });
    expect(out[0].corroboration?.intelSources).toBe(1);
    expect(out[0].confidence).toBe(88); // intel corroboration → not capped
  });

  // #933 item 18: a hit whose record names no creator (a relay platform with no orgc / createdBy, or a
  // pre-change MISP record) is not "intel backs this" — missing lineage never lifts the cap.
  it("does not count an intel hit with no recorded origin, so the single-source cap still applies", () => {
    const out = groundAndScoreFindings({
      findings: [f({ id: "f1", confidence: 88, relatedEventIds: ["e1"], relatedIocs: ["i1"] })],
      scopedEvents: [ev({ id: "e1", sources: ["OneTool"], asset: "H1" })],
      iocs: [
        ioc({
          id: "i1",
          enrichments: [
            { source: "MISP", verdict: "malicious", fetchedAt: "", originKind: "relay", origins: [] },
          ],
        }),
      ],
      graphLinkedEventIds: new Set(),
    });
    expect(out[0].corroboration?.intelSources).toBe(0);
    expect(out[0].confidence).toBe(65);
    expect(out[0].confidenceReason).toMatch(/single-source, uncorroborated/);
  });

  it("never RAISES confidence and is idempotent", () => {
    const once = groundAndScoreFindings({
      findings: [f({ id: "f1", confidence: 30, relatedEventIds: ["e1"] })],
      scopedEvents: [ev({ id: "e1", sources: ["OneTool"], asset: "H1" })],
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
    expect(once[0].confidence).toBe(30); // already below the cap — unchanged
    const twice = groundAndScoreFindings({
      findings: once,
      scopedEvents: [ev({ id: "e1", sources: ["OneTool"], asset: "H1" })],
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
    expect(twice[0].confidence).toBe(30);
    expect(twice[0].corroboration).toEqual(once[0].corroboration);
  });
});

describe("groundAndScoreFindings — content-mismatch (veridia-deep-pass false positive, 2026-07-22)", () => {
  it("floors severity and caps confidence when a High finding claims an IP absent from its cited events", () => {
    // Reproduces f13: claims RDP from 45.33.32.156 but cites three internal-IP logons that never mention it.
    const out = groundAndScoreFindings({
      findings: [
        f({
          id: "f13",
          severity: "High",
          confidence: 90,
          title: "External RDP logon from public IP address 45.33.32.156",
          description:
            "A logon consistent with RDP was observed against ws-dev-01 originating from 45.33.32.156.",
          relatedEventIds: ["40e39", "40e34", "40e2"],
        }),
      ],
      scopedEvents: [
        ev({
          id: "40e39",
          asset: "WS-FIN-01",
          sources: ["Windows Event Log"],
          description: "Successful logon LogonType=3 IpAddress=10.10.10.51",
        }),
        ev({
          id: "40e34",
          asset: "WS-FIN-01",
          sources: ["Windows Event Log"],
          description: "Successful logon LogonType=3 IpAddress=10.10.10.50",
        }),
        ev({
          id: "40e2",
          asset: "WS-FIN-01",
          sources: ["Windows Event Log"],
          description: "Failed logon LogonType=2",
        }),
      ],
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
    expect(out[0].contentMismatch).toBe(true);
    expect(out[0].severity).toBe(CONTENT_MISMATCH_SEVERITY_FLOOR);
    expect(out[0].confidence).toBe(CONTENT_MISMATCH_CONFIDENCE_CAP);
    expect(out[0].confidenceReason).toMatch(/45\.33\.32\.156/);
    expect(cap(out[0])).toEqual({ from: "High", to: "Medium", gates: ["content-mismatch"] });
  });

  it("does not flag a High finding whose claimed IP DOES appear in its cited events", () => {
    const out = groundAndScoreFindings({
      findings: [
        f({
          id: "f1",
          severity: "High",
          confidence: 90,
          title: "External RDP logon from public IP address 45.33.32.156",
          description: "RDP from 45.33.32.156.",
          relatedEventIds: ["e1"],
        }),
      ],
      scopedEvents: [
        ev({
          id: "e1",
          asset: "WS-FIN-01",
          sources: ["Windows Event Log"],
          description: "LogonType=10 IpAddress=45.33.32.156",
        }),
      ],
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
    expect(out[0].contentMismatch).toBeUndefined();
    expect(out[0].severity).toBe("High");
  });

  it("does not apply the content-mismatch check to Medium/Low findings", () => {
    const out = groundAndScoreFindings({
      findings: [
        f({
          id: "f1",
          severity: "Medium",
          confidence: 90,
          title: "Possible external logon from 45.33.32.156",
          description: "",
          relatedEventIds: ["e1"],
        }),
      ],
      scopedEvents: [
        ev({ id: "e1", asset: "WS-FIN-01", sources: ["Windows Event Log"], description: "no IP here" }),
      ],
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
    expect(out[0].contentMismatch).toBeUndefined();
    expect(out[0].severity).toBe("Medium");
  });
});

describe("groundAndScoreFindings — actor-provenance (lateral movement) gate", () => {
  // The meridian benchmark class: a lateral-movement claim to a host that has NO High/Critical event of
  // its own, resting only on a benign LogonType=3 by a reused account, must be floored — not left at the
  // deep pass's confidence 82.
  it("floors a High RDP-pivot finding whose destination host has no confirmed malicious activity", () => {
    const out = groundAndScoreFindings({
      findings: [
        f({
          id: "f5",
          severity: "High",
          confidence: 82,
          title: "Lateral movement via RDP from RDGW-01 to WS-17",
          description:
            "The attacker pivoted via RDP to WS-17, reusing the harvested credential to authenticate.",
          relatedEventIds: ["e-ws17-logon"],
        }),
      ],
      scopedEvents: [
        // WS-17 carries only a benign Low logon — no High/Critical event pins it to the attack.
        ev({
          id: "e-ws17-logon",
          asset: "WS-17.meridiancpa.com",
          severity: "Low",
          sources: ["Windows Event Log"],
          description: "Successful logon (EID 4624) MERIDIANCPA\\kevin.obrien LogonType=3",
        }),
        // The real attack High events live on OTHER hosts.
        ev({
          id: "e-rdgw",
          asset: "RDGW-01.meridiancpa.com",
          severity: "High",
          sources: ["Sysmon"],
          description: "comsvcs MiniDump LSASS",
        }),
      ],
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
    expect(out[0].lateralUnconfirmed).toBe(true);
    expect(out[0].severity).toBe(LATERAL_UNCONFIRMED_SEVERITY_FLOOR);
    expect(out[0].confidence).toBe(LATERAL_UNCONFIRMED_CONFIDENCE_CAP);
    expect(out[0].confidenceReason).toMatch(/ws-17/i);
    expect(cap(out[0])).toEqual({ from: "High", to: "Medium", gates: ["lateral-unconfirmed"] });
  });

  it("does NOT floor a pivot to a host that HAS its own confirmed High/Critical activity (real WS-12 spread)", () => {
    const out = groundAndScoreFindings({
      findings: [
        f({
          id: "f12",
          severity: "Critical",
          confidence: 90,
          title: "Ransomware spread laterally to WS-12",
          description: "The attacker pivoted to WS-12 and detonated the identical binary.",
          relatedEventIds: ["e-ws12-enc"],
        }),
      ],
      scopedEvents: [
        ev({
          id: "e-ws12-enc",
          asset: "WS-12.meridiancpa.com",
          severity: "High",
          sources: ["Sysmon"],
          description: "msidxsvc.exe --enc",
        }),
      ],
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
    expect(out[0].lateralUnconfirmed).toBeUndefined();
    expect(out[0].severity).toBe("Critical");
  });

  it("does NOT floor when the lateral finding's OWN cited evidence includes a High/Critical event", () => {
    const out = groundAndScoreFindings({
      findings: [
        f({
          id: "f1",
          severity: "High",
          confidence: 88,
          title: "Lateral movement via RDP to WS-33",
          description: "Pivot to WS-33 followed immediately by credential dumping.",
          relatedEventIds: ["e-high"],
        }),
      ],
      // WS-33 has no High event of its own in scope, BUT the finding cites a High event → defer to normal caps.
      scopedEvents: [
        ev({
          id: "e-high",
          asset: "WS-33",
          severity: "High",
          sources: ["Sysmon"],
          description: "comsvcs MiniDump on WS-33",
        }),
      ],
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
    expect(out[0].lateralUnconfirmed).toBeUndefined();
    expect(out[0].severity).toBe("High");
  });

  it("does NOT touch a non-lateral finding that merely names an uncompromised host", () => {
    const out = groundAndScoreFindings({
      findings: [
        f({
          id: "f1",
          severity: "High",
          confidence: 80,
          title: "LSASS credential dumping observed",
          description: "comsvcs MiniDump ran; note that WS-17 was also seen in baseline traffic.",
          relatedEventIds: ["e1"],
        }),
      ],
      scopedEvents: [
        ev({
          id: "e1",
          asset: "RDGW-01",
          severity: "Low",
          sources: ["Sysmon"],
          description: "comsvcs MiniDump",
        }),
      ],
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
    expect(out[0].lateralUnconfirmed).toBeUndefined();
  });
});

describe("corroborationLabel", () => {
  it("labels an ungrounded finding", () => {
    expect(corroborationLabel(f({ ungrounded: true }))).toMatch(/no cited evidence/i);
  });
  it("labels a multi-tool finding as corroborated (no warning)", () => {
    const label = corroborationLabel(
      f({ corroboration: { distinctTools: 2, distinctHosts: 3, intelSources: 1, graphLinked: false } }),
    );
    expect(label).toContain("2 tools / 3 hosts / intel ✓");
    expect(label).not.toMatch(/uncorroborated/);
  });
  it("marks a single-tool finding uncorroborated", () => {
    expect(
      corroborationLabel(
        f({ corroboration: { distinctTools: 1, distinctHosts: 1, intelSources: 0, graphLinked: false } }),
      ),
    ).toMatch(/uncorroborated/);
  });
  it("surfaces a KEV badge and an unconfirmed-lead caution", () => {
    expect(
      corroborationLabel(
        f({
          corroboration: {
            distinctTools: 2,
            distinctHosts: 1,
            intelSources: 0,
            graphLinked: false,
            kevLinked: true,
          },
        }),
      ),
    ).toMatch(/KEV/);
    expect(
      corroborationLabel(
        f({
          corroboration: {
            distinctTools: 1,
            distinctHosts: 1,
            intelSources: 0,
            graphLinked: false,
            huntArtifactOnly: true,
          },
        }),
      ),
    ).toMatch(/unconfirmed lead/i);
  });
});

describe("groundAndScoreFindings — verdict-first / hunt-artifact / KEV signals (issue #61)", () => {
  it("marks verdictFirst when a supporting event is graded (Low+), not hunt-artifact-only", () => {
    const out = groundAndScoreFindings({
      findings: [f({ id: "f1", confidence: 90, relatedEventIds: ["e1"] })],
      scopedEvents: [ev({ id: "e1", severity: "High", sources: ["EDR"], asset: "H1" })],
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
    expect(out[0].corroboration?.verdictFirst).toBe(true);
    expect(out[0].corroboration?.huntArtifactOnly).toBe(false);
  });

  it("marks huntArtifactOnly and caps at 55 when every supporting event is Info telemetry", () => {
    const out = groundAndScoreFindings({
      findings: [f({ id: "f1", confidence: 90, relatedEventIds: ["e1"] })],
      scopedEvents: [
        ev({
          id: "e1",
          severity: "Info",
          sources: ["Velociraptor"],
          asset: "H1",
          artifactName: "Windows.NTFS.MFT",
        }),
      ],
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
    expect(out[0].corroboration?.huntArtifactOnly).toBe(true);
    expect(out[0].corroboration?.verdictFirst).toBe(false);
    expect(out[0].confidence).toBe(HUNT_ARTIFACT_CONFIDENCE_CAP);
    expect(out[0].confidenceReason).toMatch(/hunt-collection artifacts/i);
  });

  it("does NOT apply the hunt-artifact cap when intel or KEV backs it", () => {
    const out = groundAndScoreFindings({
      findings: [f({ id: "f1", confidence: 90, relatedEventIds: ["e1"], relatedIocs: ["i1"] })],
      scopedEvents: [ev({ id: "e1", severity: "Info", sources: ["Velociraptor"], asset: "H1" })],
      iocs: [
        ioc({
          id: "i1",
          enrichments: [{ source: "VirusTotal", verdict: "malicious", fetchedAt: "", status: "live" }],
        }),
      ],
      graphLinkedEventIds: new Set(),
    });
    expect(out[0].corroboration?.huntArtifactOnly).toBe(true);
    expect(out[0].confidence).toBe(90); // intel lifts it above the hunt-artifact cap
  });

  it("marks kevLinked and exempts a single-source finding from the 65 cap", () => {
    const out = groundAndScoreFindings({
      findings: [
        f({
          id: "f1",
          confidence: 90,
          relatedEventIds: ["e1"],
          description: "exploitation of CVE-2024-38094",
        }),
      ],
      scopedEvents: [ev({ id: "e1", severity: "High", sources: ["OneTool"], asset: "H1" })],
      iocs: [],
      graphLinkedEventIds: new Set(),
      kevCveIds: new Set(["CVE-2024-38094"]),
    });
    expect(out[0].corroboration?.kevLinked).toBe(true);
    expect(out[0].confidence).toBe(90); // KEV is independent corroboration → not single-source-capped
  });

  it("kevLinked reads CVEs from a supporting event's message and related IOC values", () => {
    const viaEvent = groundAndScoreFindings({
      findings: [f({ id: "f1", relatedEventIds: ["e1"] })],
      scopedEvents: [
        ev({
          id: "e1",
          severity: "High",
          message: "Suspected CVE-2023-1234 exploit",
          sources: ["T"],
          asset: "H",
        }),
      ],
      iocs: [],
      graphLinkedEventIds: new Set(),
      kevCveIds: new Set(["CVE-2023-1234"]),
    });
    expect(viaEvent[0].corroboration?.kevLinked).toBe(true);
    const notInKev = groundAndScoreFindings({
      findings: [f({ id: "f1", relatedEventIds: ["e1"], description: "CVE-2000-9999" })],
      scopedEvents: [ev({ id: "e1", severity: "High", sources: ["T"], asset: "H" })],
      iocs: [],
      graphLinkedEventIds: new Set(),
      kevCveIds: new Set(["CVE-2024-38094"]),
    });
    expect(notInKev[0].corroboration?.kevLinked).toBe(false);
  });
});

describe("groundAndScoreFindings — Sigma-associated KEV CVEs (#3597)", () => {
  const stamped = { producer: { tool: "IIS", ruleVersions: ["sigma:r:abc:test:high:none"] } } as never;
  const line = (level: string, graded: boolean) =>
    `GET /ecp/x\nSigma rule: Reset Pattern [r1] — level ${level}, status test, associated CVEs${graded ? "" : " (rule did not grade this row)"}: CVE-2021-26858, SigmaHQ r, https://x`;
  const run = (message: string) =>
    groundAndScoreFindings({
      findings: [f({ id: "f1", relatedEventIds: ["e1"] })],
      scopedEvents: [
        ev({ id: "e1", severity: "High", message, sources: ["T"], asset: "H", canonical: stamped }),
      ],
      iocs: [],
      graphLinkedEventIds: new Set(),
      kevCveIds: new Set(["CVE-2021-26858"]),
    })[0].corroboration?.kevLinked;

  it("a high rule that graded the row links its associated CVE", () => {
    expect(run(line("high", true))).toBe(true);
  });

  it("a rule that only labelled the row, or a medium one, does not", () => {
    expect(run(line("high", false))).toBe(false);
    expect(run(line("medium", true))).toBe(false);
  });
});

describe("groundAndScoreFindings — decoy binary gate (#1502)", () => {
  const MIMI_DESC =
    "Chainsaw/Sigma: Binary Rename - Sysmon Process create (EID 1) - Image=C:\\T\\mimikatz.exe - CommandLine=mimikatz.exe privilege::debug sekurlsa::logonpasswords [renamed binary: mimikatz.exe is really Cmd.Exe]";
  const decoy = ev({
    id: "d",
    description: MIMI_DESC,
    processName: "mimikatz.exe",
    commandLine: "mimikatz.exe privilege::debug",
    sources: ["Velociraptor", "Chainsaw"],
    mitreTechniques: ["T1036.003", "T1003"],
  });
  const mft = ev({
    id: "m",
    description: "DetectRaptor MFT detection: Mimikatz Tools — mimikatz.exe",
    path: "\\\\.\\C:\\T\\mimikatz.exe",
    sources: ["Velociraptor"],
    artifactName: "DetectRaptor.Windows.Detection.MFT",
  });
  const prefetch = ev({
    id: "p",
    description: "MIMIKATZ.EXE-A84515FA.pf",
    path: "\\\\.\\C:\\Windows\\Prefetch\\MIMIKATZ.EXE-A84515FA.pf",
    sources: ["Velociraptor"],
    artifactName: "DetectRaptor.Windows.Detection.MFT",
  });
  const base = { iocs: [], graphLinkedEventIds: new Set<string>(["d", "m"]) };

  it("floors a Critical/92 'LSASS dump' built only on the renamed cmd.exe and its file traces", () => {
    const out = groundAndScoreFindings({
      ...base,
      findings: [f({ id: "f1", severity: "Critical", confidence: 92, relatedEventIds: ["d", "m", "p"] })],
      scopedEvents: [decoy, mft, prefetch],
    });
    expect(out[0].severity).toBe(DECOY_BINARY_SEVERITY_FLOOR);
    expect(out[0].confidence).toBe(DECOY_BINARY_CONFIDENCE_CAP);
    expect(out[0].decoyBinary).toBe(true);
    expect(out[0].confidenceReason).toMatch(/mimikatz\.exe is a renamed Cmd\.Exe/);
    expect(cap(out[0])).toEqual({ from: "Critical", to: "Medium", gates: ["decoy-binary"] });
    expect(out[0].execution).toBeUndefined();
  });

  it("leaves a finding alone when an independent behavioral row backs it", () => {
    const lsass = ev({
      id: "l",
      description: "Sysmon EID 10: mimikatz.exe → lsass.exe",
      processName: "mimikatz.exe",
      pid: 7,
      sources: ["Sysmon"],
    });
    const out = groundAndScoreFindings({
      ...base,
      findings: [f({ id: "f1", severity: "Critical", confidence: 92, relatedEventIds: ["d", "l"] })],
      scopedEvents: [decoy, lsass],
    });
    expect(out[0].severity).toBe("Critical");
    expect(out[0].confidence).toBe(92);
    expect(out[0].decoyBinary).toBeUndefined();
  });

  it("records the flag on an already-Medium finding without raising anything", () => {
    const out = groundAndScoreFindings({
      ...base,
      findings: [f({ id: "f1", severity: "Medium", confidence: 30, relatedEventIds: ["d"] })],
      scopedEvents: [decoy],
    });
    expect(out[0].severity).toBe("Medium");
    expect(out[0].confidence).toBe(30);
    expect(out[0].decoyBinary).toBe(true);
  });

  it("clears a stale flag when the evidence no longer is decoy-only", () => {
    const lsass = ev({ id: "l", description: "EID 10", processName: "mimikatz.exe", pid: 7 });
    const out = groundAndScoreFindings({
      ...base,
      findings: [
        f({ id: "f1", severity: "High", confidence: 80, decoyBinary: true, relatedEventIds: ["d", "l"] }),
      ],
      scopedEvents: [decoy, lsass],
    });
    expect(out[0].decoyBinary).toBeUndefined();
  });
});

describe("groundAndScoreFindings — build baseline gate (#1529)", () => {
  // Rows the import seam already capped: scenario 018's provisioning-day log clear and the Packer
  // account burst, both carrying the build-time mark.
  const build = { marker: "packer", window: "2025-12-05T02:13:39Z/2025-12-05T03:57:07Z" };
  const logClear = ev({
    id: "b1",
    timestamp: "2025-12-05T03:26:42Z",
    severity: "Low",
    description: "Security audit log cleared (EID 1102) [build-time: packer, 2025-12-05T02:13Z–03:57Z]",
    buildTime: build,
    sources: ["Chainsaw", "Velociraptor"],
  });
  const vagrant = ev({
    id: "b2",
    timestamp: "2026-08-26T13:52:14Z",
    severity: "Low",
    description:
      "Member added to local security group (EID 4732) - Builtin\\Administrators, WORKGROUP\\WIN-0NNTB2RTNB1$ [build-time: packer, 2026-08-26T13:20Z–14:23Z]",
    buildTime: {
      marker: "machine-account provisioning",
      window: "2026-08-26T13:20:08Z/2026-08-26T14:23:10Z",
    },
    sources: ["Chainsaw", "Velociraptor"],
  });
  const beacon = ev({
    id: "s1",
    timestamp: "2026-09-22T08:32:10Z",
    severity: "High",
    description: "Cobalt Strike beacon to 203.0.113.10:443",
    sources: ["Velociraptor"],
  });
  const base = { iocs: [], graphLinkedEventIds: new Set<string>() };

  it("floors the Critical 'logs cleared' finding whose every cited row is the build", () => {
    const out = groundAndScoreFindings({
      ...base,
      findings: [
        f({
          id: "f1",
          severity: "Critical",
          confidence: 92,
          firstSeen: "2025-12-05T03:26:42Z",
          relatedEventIds: ["b1", "b2"],
        }),
      ],
      scopedEvents: [logClear, vagrant],
    });
    expect(out[0].severity).toBe(BUILD_BASELINE_SEVERITY_FLOOR);
    expect(out[0].confidence).toBe(BUILD_BASELINE_CONFIDENCE_CAP);
    expect(out[0].buildBaseline).toBe(true);
    expect(out[0].confidenceReason).toMatch(/provisioning window/i);
    expect(cap(out[0])).toEqual({ from: "Critical", to: "Low", gates: ["build-baseline"] });
  });

  it("keeps a mixed finding graded but dates it from the first row outside the build", () => {
    const out = groundAndScoreFindings({
      ...base,
      findings: [
        f({
          id: "f3",
          severity: "High",
          confidence: 80,
          firstSeen: "2025-12-05T03:26:42Z",
          relatedEventIds: ["b1", "s1"],
        }),
      ],
      scopedEvents: [logClear, beacon],
    });
    expect(out[0].severity).toBe("High");
    expect(out[0].buildBaseline).toBeUndefined();
    expect(out[0].firstSeen).toBe("2026-09-22T08:32:10Z");
    expect(out[0].confidenceReason).toMatch(/1 of 2 cited events are the host's own provisioning/);
  });

  it("clears a stale flag when the rows are no longer build-time", () => {
    const out = groundAndScoreFindings({
      ...base,
      findings: [
        f({
          id: "f1",
          severity: "High",
          confidence: 70,
          buildBaseline: true,
          firstSeen: "2026-09-22T08:32:10Z",
          relatedEventIds: ["s1"],
        }),
      ],
      scopedEvents: [beacon],
    });
    expect(out[0].buildBaseline).toBeUndefined();
    expect(out[0].severity).toBe("High");
  });
});

describe("groundAndScoreFindings — Defender-tamper timing cap (#1941)", () => {
  const CMD = "Set-MpPreference -DisableRealtimeMonitoring $true";
  const history = ev({
    id: "ps",
    timestamp: "2026-10-05T13:24:48Z",
    severity: "Medium",
    description: CMD,
    artifactName: "DetectRaptor.Windows.Detection.Powershell.PSReadline",
    path: "C:\\Users\\a\\AppData\\Roaming\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt",
    sources: ["Velociraptor"],
  });
  // Ten High rows on 10-05 — the attack burst.
  const burst = Array.from({ length: 10 }, (_, i) =>
    ev({ id: `b${i}`, timestamp: `2026-10-05T10:${String(i).padStart(2, "0")}:00Z`, sources: ["Hayabusa"] }),
  );
  const early = ev({
    id: "5001",
    timestamp: "2026-09-30T10:00:00Z",
    description: "EID 5001 Real-time Protection Disabled",
    sources: ["Hayabusa"],
  });
  const inBurst = ev({
    id: "5001b",
    timestamp: "2026-10-05T10:30:00Z",
    description: "EID 5001 Real-time Protection Disabled",
    sources: ["Hayabusa"],
  });
  const tamper = (p: Partial<Finding>): Finding =>
    f({ title: "Microsoft Defender real-time protection disabled", mitreTechniques: ["T1562.001"], ...p });
  const run = (findings: Finding[], extra: ForensicEvent[]): Finding[] =>
    groundAndScoreFindings({
      findings,
      scopedEvents: [...burst, ...extra],
      iocs: [],
      graphLinkedEventIds: new Set(),
    });
  const timing = (x: Finding): unknown => (x as Finding & { tamperTiming?: string }).tamperTiming;

  it("caps a High tamper finding whose only evidence is console history at Medium, marked date unknown", () => {
    const out = run([tamper({ severity: "High", confidence: 65, relatedEventIds: ["ps"] })], [history]);
    expect(out[0].severity).toBe("Medium");
    expect(timing(out[0])).toBe("date-unknown");
    expect(out[0].confidenceReason).toMatch(/console history/i);
    expect(out[0].confidenceReason).toMatch(/no per-line time/i);
    expect(cap(out[0])).toEqual({ from: "High", to: "Medium", gates: ["tamper-timing"] });
  });

  it("caps a tamper finding dated 5 days before the burst at Medium, marked before the incident", () => {
    const out = run([tamper({ severity: "Critical", confidence: 80, relatedEventIds: ["5001"] })], [early]);
    expect(out).toHaveLength(1);
    expect(out[0].severity).toBe("Medium");
    expect(timing(out[0])).toBe("before-incident");
    expect(out[0].confidenceReason).toMatch(/before the main activity burst/i);
  });

  it("leaves a High tamper finding inside the burst alone", () => {
    const out = run([tamper({ severity: "High", confidence: 80, relatedEventIds: ["5001b"] })], [inBurst]);
    expect(out[0].severity).toBe("High");
    expect(timing(out[0])).toBeUndefined();
  });

  it("leaves mixed console-history and in-burst evidence alone", () => {
    const out = run([tamper({ severity: "High", relatedEventIds: ["ps", "5001b"] })], [history, inBurst]);
    expect(out[0].severity).toBe("High");
    expect(timing(out[0])).toBeUndefined();
  });

  it("leaves a non-tamper finding that cites only console history alone", () => {
    const out = run(
      [f({ title: "Recon commands run", severity: "High", relatedEventIds: ["ps"] })],
      [history],
    );
    expect(out[0].severity).toBe("High");
    expect(timing(out[0])).toBeUndefined();
  });

  it("never changes row severity", () => {
    const rows = [history, early];
    run([tamper({ severity: "High", relatedEventIds: ["ps"] })], rows);
    expect(history.severity).toBe("Medium");
    expect(early.severity).toBe("High");
  });

  it("is idempotent on a second pass", () => {
    const once = run([tamper({ severity: "High", confidence: 65, relatedEventIds: ["ps"] })], [history]);
    const twice = run(once, [history]);
    expect(twice[0].severity).toBe("Medium");
    expect(timing(twice[0])).toBe("date-unknown");
    expect(cap(twice[0])).toEqual({ from: "High", to: "Medium", gates: ["tamper-timing"] });
    expect(twice[0].confidenceReason).toBe(once[0].confidenceReason);
  });

  it("clears a stale marker once the evidence moves inside the burst", () => {
    const stale = {
      ...tamper({ severity: "High", relatedEventIds: ["5001b"] }),
      tamperTiming: "before-incident",
    };
    const out = run([stale], [inBurst]);
    expect(timing(out[0])).toBeUndefined();
  });
});

describe("groundAndScoreFindings — lab-setup gate (#1946)", () => {
  const DND = "c:\\users\\vagrant\\appdata\\local\\temp\\vmware-vagrant\\vmwarednd\\f47a154c\\recon.ps1";
  const paths = labSetupPaths({});
  const dnd1 = capLabSetupRow(ev({ id: "d1", path: DND, sources: ["THOR"] }), paths);
  const dnd2 = capLabSetupRow(ev({ id: "d2", path: DND, sources: ["DetectRaptor"] }), paths);
  const beacon = ev({ id: "s1", description: "Cobalt Strike beacon", sources: ["Velociraptor"] });
  const base = { iocs: [], graphLinkedEventIds: new Set<string>() };
  const flag = (x: Finding): boolean | undefined => (x as Finding & { labSetup?: boolean }).labSetup;

  it("caps a High finding whose every cited row is lab setup at Medium, with a flag and a reason", () => {
    const out = groundAndScoreFindings({
      ...base,
      findings: [f({ id: "f1", severity: "High", relatedEventIds: ["d1", "d2"] })],
      scopedEvents: [dnd1, dnd2],
    });
    expect(out[0].severity).toBe("Medium");
    expect(flag(out[0])).toBe(true);
    expect(out[0].confidenceReason).toMatch(/lab-setup folder/);
    expect(cap(out[0])).toEqual({ from: "High", to: "Medium", gates: ["lab-setup"] });
  });

  it("keeps the grade of a finding with mixed evidence", () => {
    const out = groundAndScoreFindings({
      ...base,
      findings: [f({ id: "f2", severity: "High", relatedEventIds: ["d1", "s1"] })],
      scopedEvents: [dnd1, beacon],
    });
    expect(out[0].severity).toBe("High");
    expect(flag(out[0])).toBeUndefined();
  });

  it("clears a stale flag once the rows are no longer lab setup", () => {
    const stale = { ...f({ id: "f3", severity: "High", relatedEventIds: ["s1"] }), labSetup: true };
    const out = groundAndScoreFindings({ ...base, findings: [stale], scopedEvents: [beacon] });
    expect(flag(out[0])).toBeUndefined();
  });
});

describe("groundAndScoreFindings — echo-only command gate (#1948)", () => {
  const base = { iocs: [], graphLinkedEventIds: new Set<string>() };
  const echoRow = (id: string, commandLine: string, over: Partial<ForensicEvent> = {}): ForensicEvent =>
    ev({ id, severity: "High", processName: "cmd.exe", commandLine, sources: ["Hayabusa"], ...over });
  const run = (events: ForensicEvent[], severity: Finding["severity"] = "High"): Finding =>
    groundAndScoreFindings({
      ...base,
      findings: [f({ id: "f1", severity, confidence: 60, relatedEventIds: events.map((e) => e.id) })],
      scopedEvents: events,
    })[0];

  it("caps a High finding that cites only `cmd /c echo` rows, and leaves the rows alone", () => {
    const rows = [echoRow("a", "cmd.exe /c echo canary one"), echoRow("b", "cmd /c echo canary two")];
    const out = run(rows);
    expect(out.severity).toBe(ECHO_ONLY_SEVERITY_CAP);
    expect(out.confidenceReason).toMatch(/echo only, no effect/);
    expect(cap(out)).toEqual({ from: "High", to: "Medium", gates: ["echo-only"] });
    expect(rows.every((e) => e.severity === "High")).toBe(true);
  });

  // A trusted rename row reaches the #1502 decoy gate first; either way the rename fact stays visible.
  it("keeps the rename fact of a renamed cmd.exe in the reason", () => {
    const renamed = echoRow("r", "wmiexec.exe /c echo canary", {
      processName: "wmiexec.exe",
      description: "Process wmiexec.exe [renamed binary: wmiexec.exe is really Cmd.Exe]",
      sources: ["velociraptor"],
      mitreTechniques: ["T1036"],
    });
    const out = run([renamed], "Critical");
    expect(out.severity).toBe("Medium");
    expect(out.confidenceReason).toMatch(/wmiexec\.exe is a renamed cmd\.exe/i);
  });

  it("caps echo rows plus a presence trace of the same file", () => {
    const mft = ev({
      id: "m",
      severity: "Info",
      artifactName: "MFT",
      path: "C:\\Windows\\System32\\cmd.exe",
    });
    expect(run([echoRow("a", "cmd /c echo x"), mft]).severity).toBe("Medium");
  });

  it.each([
    "cmd /c echo x & whoami",
    "cmd /c echo x > C:\\Users\\Public\\f.txt",
    "cmd /c echo x | clip",
    "cmd /c echo %X%",
    "cmd /k echo x",
  ])("keeps the grade for %j", (cl) => {
    expect(run([echoRow("a", cl)]).severity).toBe("High");
  });

  it("keeps the grade on mixed evidence", () => {
    const net = ev({ id: "n", severity: "High", dstIp: "203.0.113.5", port: 445 });
    expect(run([echoRow("a", "cmd /c echo x"), net]).severity).toBe("High");
  });

  it("keeps the grade when the first word is not cmd and the row does not identify cmd.exe", () => {
    const row = echoRow("a", "wmiexec.exe /c echo x", { processName: "wmiexec.exe" });
    expect(run([row]).severity).toBe("High");
  });

  it("never raises a Medium finding", () => {
    const out = run([echoRow("a", "cmd /c echo x")], "Medium");
    expect(out.severity).toBe("Medium");
    expect(out.confidenceReason ?? "").not.toMatch(/echo only/);
  });
});
